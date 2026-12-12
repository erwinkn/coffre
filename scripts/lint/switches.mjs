import { createRequire } from 'node:module';
import { globSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const ts = createRequire(new URL('../../packages/client/package.json', import.meta.url))('typescript');

export function missingCases(checker, node) {
  if (node.caseBlock.clauses.some(ts.isDefaultClause)) return [];
  const type = checker.getTypeAtLocation(node.expression);
  if (!type.isUnion()) return [];
  const literals = type.types.filter(member => member.isLiteral() ||
    member.flags & (ts.TypeFlags.BooleanLiteral | ts.TypeFlags.Null | ts.TypeFlags.Undefined));
  const covered = node.caseBlock.clauses.map(clause => checker.getTypeAtLocation(clause.expression));
  return literals
    .filter(member => !covered.some(value => checker.isTypeAssignableTo(value, member) && checker.isTypeAssignableTo(member, value)))
    .map(member => checker.typeToString(member));
}

function check() {
  const root = process.cwd();
  const files = globSync('packages/*/{src,test,scripts}/**/*.{ts,tsx}').filter(file => file !== 'packages/ui/src/routeTree.gen.ts');
  if (files.length === 0) throw new Error('No package sources found');
  const config = ts.readConfigFile('tsconfig.base.json', ts.sys.readFile);
  if (config.error) throw new Error(ts.flattenDiagnosticMessageText(config.error.messageText, '\n'));
  const { options } = ts.parseJsonConfigFileContent({ ...config.config, files }, ts.sys, root);
  const program = ts.createProgram(files, { ...options, jsx: ts.JsxEmit.ReactJSX });
  const checker = program.getTypeChecker();
  function visit(node) {
    if (ts.isSwitchStatement(node)) {
      const missing = missingCases(checker, node);
      if (missing.length) {
        const file = node.getSourceFile();
        const { line, character } = file.getLineAndCharacterOfPosition(node.getStart());
        console.error(`${file.fileName}:${line + 1}:${character + 1} switch is missing ${missing.join(', ')}`);
        process.exitCode = 1;
      }
    }
    ts.forEachChild(node, visit);
  }
  for (const file of files) visit(program.getSourceFile(file));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) check();
