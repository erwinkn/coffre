import path from 'node:path';

const packageImports = {
  meta: {
    type: 'problem',
    schema: [],
    messages: {
      otherPackage: "Import another package by name, '@coffre/{{name}}', not by path.",
      outsidePackages: 'What ships in src/ cannot import from outside its package.',
    },
  },
  create(context) {
    const file = path.relative(context.cwd, context.filename).split(path.sep);
    if (file[0] !== 'packages' || file.length < 4) return {};
    const [, own, dir] = file;

    function check(source) {
      if (source?.type !== 'Literal' || typeof source.value !== 'string' || !source.value.startsWith('.')) return;
      const target = path.relative(context.cwd, path.resolve(path.dirname(context.filename), source.value)).split(path.sep);
      if (target[0] === 'packages' && target[1] === own) return;
      if (target[0] === 'packages') {
        context.report({ node: source, messageId: 'otherPackage', data: { name: target[1] } });
      } else if (dir === 'src') {
        context.report({ node: source, messageId: 'outsidePackages' });
      }
    }

    return {
      ImportDeclaration: (node) => check(node.source),
      ExportNamedDeclaration: (node) => check(node.source),
      ExportAllDeclaration: (node) => check(node.source),
      ImportExpression: (node) => check(node.source),
    };
  },
};

export default {
  meta: { name: 'coffre' },
  rules: {
    'package-imports': packageImports,
  },
};
