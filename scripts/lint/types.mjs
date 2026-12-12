export default {
  meta: { type: 'problem', schema: [], messages: { suppression: 'Fix the type. Only negative type tests may use @ts-expect-error.' } },
  create(context) {
    return {
      Program() {
        const { sourceCode } = context;
        for (const scope of sourceCode.scopeManager.scopes) {
          if (scope.type !== 'functionType' && scope.type !== 'mappedType' && scope.block.type !== 'TSEmptyBodyFunctionExpression') continue;
          for (const variable of scope.variables) {
            if (variable.defs.some(def => def.type === 'Parameter' || scope.type === 'mappedType')) {
              sourceCode.markVariableAsUsed(variable.name, scope.block);
            }
          }
        }
        for (const { value, loc } of sourceCode.getAllComments()) {
          const directive = value.match(/^[\s*/]*@ts-(ignore|nocheck|expect-error)\b/m);
          if (!directive) continue;
          if (directive[1] === 'expect-error' && context.filename.endsWith('.test.ts')) continue;
          context.report({ loc, messageId: 'suppression' });
        }
      },
    };
  },
};
