/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Dillon Mulroy
 * Adapted from https://github.com/dmmulroy/anti-slop (63dbb09f73438e550a6991dc6d778f979ffbf183)
 */

import { isFunction, memberName } from '../ast.mjs';

const isAssertion = (node) =>
  node.type === 'TSAsExpression' || node.type === 'TSTypeAssertion';

const unwrap = (node) => {
  while (
    node.type === 'ParenthesizedExpression' ||
    node.type === 'TSParenthesizedType'
  )
    node = node.expression ?? node.typeAnnotation;
  return node;
};

const rule = (description, message, create) => ({
  meta: { type: 'problem', docs: { description }, messages: { message } },
  create,
});

const noChainedTypeAssertions = rule(
  'Disallow chained type assertions such as `x as unknown as T`.',
  'This assertion chain discards type evidence. Keep the original precise type, or parse untrusted input at its boundary before narrowing it.',
  (context) => {
    const check = (node) => {
      const inner = unwrap(node.expression);
      if (isAssertion(inner)) context.report({ node, messageId: 'message' });
    };
    return { TSAsExpression: check, TSTypeAssertion: check };
  },
);

const COPY_METHODS = new Set([
  'concat',
  'slice',
  'toSpliced',
  'toSorted',
  'toReversed',
  'with',
]);
const isReducer = (fn) => {
  const call = fn?.parent;
  return (
    call?.type === 'CallExpression' &&
    call.arguments[0] === fn &&
    ['reduce', 'reduceRight'].includes(memberName(call.callee))
  );
};
const noReduceAccumulatorCopy = rule(
  'Disallow copying a reducer accumulator on every iteration.',
  'Do not copy the reducer accumulator on every iteration; growing copies can cause quadratic work. Mutate a fresh, locally owned accumulator and return it, or use a plain loop/flatMap.',
  (context) => {
    if (!context.sourceCode.text.includes('reduce')) return {};
    return {
      SpreadElement(node) {
        if (!['ObjectExpression', 'ArrayExpression'].includes(node.parent.type)) return;
        let fn = node.parent;
        while (fn && !isFunction(fn)) fn = fn.parent;
        if (isReducer(fn) && fn.params[0]?.type === 'Identifier' &&
            node.argument.type === 'Identifier' && fn.params[0].name === node.argument.name)
          context.report({ node, messageId: 'message' });
      },
      CallExpression(node) {
        let fn = node.parent;
        while (fn && !isFunction(fn)) fn = fn.parent;
        if (!isReducer(fn) || fn.params[0]?.type !== 'Identifier') return;
        const isAccumulator = (arg) =>
          arg?.type === 'Identifier' && arg.name === fn.params[0].name;
        const { callee, arguments: args } = node;
        const method = memberName(callee);
        const owner = callee.object?.name;
        const copies =
          (owner === 'Object' &&
            method === 'assign' &&
            args[0]?.type === 'ObjectExpression' &&
            args.slice(1).some(isAccumulator)) ||
          (owner === 'Array' && method === 'from' && isAccumulator(args[0])) ||
          (COPY_METHODS.has(method) &&
            fn.parent.arguments[1]?.type === 'ArrayExpression' &&
            isAccumulator(callee.object));
        if (copies) context.report({ node, messageId: 'message' });
      },
    };
  },
);

const looseValue = (type) => {
  const value = unwrap(type);
  if (value.type === 'TSUnknownKeyword') return 'unknown';
  if (value.type === 'TSAnyKeyword') return 'any';
  if (value.type === 'TSObjectKeyword') return 'object';
  if (value.type === 'TSTypeLiteral' && value.members.length === 0)
    return 'empty-object';
  if (value.type === 'TSUnionType' && value.types.some(looseValue))
    return 'union';
  return null;
};
const inConstraint = (node) => {
  for (let child = node; child.parent; child = child.parent)
    if (
      child.parent.type === 'TSTypeParameter' &&
      child.parent.constraint === child
    )
      return true;
  return false;
};
const noUnsafeDictionaryType = {
  meta: {
    ...rule(
      'Disallow dictionaries whose values are unknown, any, object or {}.',
      "This dictionary's {{value}} value type gives callers no concrete value contract. Use an owner/schema-derived value type; parse external payloads before insertion.",
    ).meta,
    schema: [{ type: 'array', items: { type: 'string' }, uniqueItems: true }],
  },
  create(context) {
    const check = (node, valueType) => {
      const value = valueType && looseValue(valueType);
      if (value && !inConstraint(node))
        context.report({ node, messageId: 'message', data: { value } });
    };
    return {
      TSTypeReference(node) {
        if (node.typeName.name === 'Record')
          check(node, node.typeArguments?.params[1]);
      },
      TSIndexSignature(node) {
        const owner = node.parent.parent;
        if (owner.type === 'TSTypeAliasDeclaration' && context.options[0]?.includes(owner.id.name)) return;
        check(node, node.typeAnnotation?.typeAnnotation);
      },
      TSMappedType(node) {
        check(node, node.typeAnnotation);
      },
    };
  },
};

const isUnknown = (type, promised = false) => {
  const value = unwrap(type);
  return (
    value.type === 'TSUnknownKeyword' ||
    (value.type === 'TSUnionType' &&
      value.types.some((member) => isUnknown(member, promised))) ||
    (promised &&
      value.type === 'TSTypeReference' &&
      ['Promise', 'PromiseLike'].includes(value.typeName.name) &&
      isUnknown(value.typeArguments?.params[0] ?? value))
  );
};
const noUnknownReturns = rule(
  'Disallow functions that return unknown or Promise<unknown>.',
  'This function exposes `unknown` to its caller. Parse the value at its boundary and return a named domain type.',
  (context) => {
    const check = (node) => {
      const type = node.returnType?.typeAnnotation;
      if (type && isUnknown(type, true))
        context.report({ node: type, messageId: 'message' });
    };
    return {
      ArrowFunctionExpression: check,
      FunctionDeclaration: check,
      FunctionExpression: check,
      TSDeclareFunction: check,
      TSEmptyBodyFunctionExpression: check,
      TSFunctionType: check,
      TSMethodSignature: check,
      TSCallSignatureDeclaration: check,
    };
  },
);

const noUnknownTypeAliases = rule(
  'Disallow type aliases of unknown.',
  'Type alias `{{alias}}` hides `unknown`. Keep `unknown` explicit at the parsing boundary or on an allowed `cause` field; otherwise use the parsed owner type.',
  (context) => {
    if (!context.sourceCode.text.includes('unknown')) return {};
    return {
      TSTypeAliasDeclaration(node) {
        if (isUnknown(node.typeAnnotation))
          context.report({
            node: node.id,
            messageId: 'message',
            data: { alias: node.id.name },
          });
      },
    };
  },
);

const noReflect = rule(
  'Disallow the global Reflect API.',
  '`Reflect.{{method}}` bypasses the type checker. Narrow with `in`, `instanceof` or a type guard, parse an outside payload with a schema, and call or construct typed functions directly.',
  (context) => {
    if (!context.sourceCode.text.includes('Reflect')) return {};
    return {
      MemberExpression(node) {
        if (
          node.object.type === 'Identifier' &&
          node.object.name === 'Reflect' &&
          context.sourceCode.isGlobalReference(node.object)
        )
          context.report({
            node,
            messageId: 'message',
            data: { method: memberName(node) ?? '[…]' },
          });
      },
    };
  },
);

export default {
  meta: { name: 'anti-slop' },
  rules: {
    'no-chained-type-assertions': noChainedTypeAssertions,
    'no-reduce-accumulator-copy': noReduceAccumulatorCopy,
    'no-unsafe-dictionary-type': noUnsafeDictionaryType,
    'no-unknown-returns': noUnknownReturns,
    'no-unknown-type-aliases': noUnknownTypeAliases,
    'no-reflect': noReflect,
  },
};
