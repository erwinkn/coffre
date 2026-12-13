const SAFETY = /^\s*Safety:\s+\S/;
const OTHER = /^(Safety:|Issue:|External\()/;
const BLANK_LINE = /^[ \t]*$/;
const LINE_END = /[\n\r\u2028\u2029]/;

const DIRECTIVES = [
  /^\/ <reference /,
  /^\s*[#@]__(PURE|NO_SIDE_EFFECTS)__\s*$/,
  /^\s*@vite-ignore\s*$/,
  /^\s*(oxfmt|prettier)-ignore\b/,
  /^\s*(oxlint|eslint)-(disable|enable)\b/,
  /^\s*@ts-(expect-error|ignore|nocheck|check)\b/,
];
const LICENSE =
  /^[\s*]*(SPDX-License-Identifier: \S|Copyright\b)/m;
const prose = (comment) =>
  comment.value.replace(/^[\s*]+/, '').replace(/[\s*]+$/, '');

const startsOtherKind = (comment) =>
  OTHER.test(prose(comment)) ||
  LICENSE.test(comment.value) ||
  DIRECTIVES.some((d) => d.test(prose(comment)));

const isSafetyComment = (comment) =>
  comment.type === 'Line' && SAFETY.test(comment.value);

const isConstAssertion = (node) =>
  node.typeAnnotation.type === 'TSTypeReference' &&
  node.typeAnnotation.typeName.type === 'Identifier' &&
  node.typeAnnotation.typeName.name === 'const';

const ownLine = (text, comment) => {
  let i = comment.start;
  while (i > 0 && !LINE_END.test(text[i - 1])) i--;
  return BLANK_LINE.test(text.slice(i, comment.start));
};

function safetyGroups(comments, text) {
  const groups = [];
  comments.forEach((comment, i) => {
    if (!isSafetyComment(comment)) return;
    const next = comments[i + 1];
    const continues =
      ownLine(text, comment) &&
      next?.type === 'Line' &&
      ownLine(text, next) &&
      next.loc.start.line === comment.loc.end.line + 1 &&
      !startsOtherKind(next);
    groups.push(continues ? [comment, next] : [comment]);
  });
  return groups;
}

const covers = (text, group, assertion) => {
  const { start, end } = assertion.loc;
  const [first] = group;
  if (!ownLine(text, first))
    return (
      first.loc.start.line === start.line || first.loc.start.line === end.line
    );
  const last = group.at(-1).loc.end.line;
  return last === start.line - 1 || last === end.line - 1;
};

export const ISSUE =
  /^\s*Issue: https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/(issues|pull)\/\d+([#?/]\S*)?\s*$/;
const NEXT_LINE = /^[ \t]*\r?\n[ \t]*$/;
const EXTERNAL = /^External\(([^()]+)\):\s+\S/;
const BLANK = /^\s*$/;

export function allowed(comments, text, parties = []) {
  const keep = new Set();
  const unknown = new Set();
  let header = true;
  let end = 0;
  let open = null;
  for (const comment of comments) {
    const between = text.slice(end, comment.start);
    header &&= BLANK.test(between);
    end = comment.end;
    const continues =
      open && comment.type === 'Line' && NEXT_LINE.test(between);
    const into = open;
    open = null;
    if (
      comment.type === 'Shebang' ||
      (header && LICENSE.test(comment.value)) ||
      (comment.type === 'Line' && ISSUE.test(comment.value)) ||
      DIRECTIVES.some((d) => d.test(prose(comment)))
    ) {
      keep.add(comment);
      continue;
    }
    if (isSafetyComment(comment)) continue;
    const party = prose(comment).match(EXTERNAL)?.[1];
    if (continues && party === undefined) {
      into.add(comment);
      continue;
    }
    if (party === undefined || /\n[^]*\n/.test(comment.value)) continue;
    const set = parties.includes(party) ? keep : unknown;
    set.add(comment);
    if (comment.type === 'Line') open = set;
  }
  return { keep, unknown };
}

const SPACE = /[ \t]/;
const OPENS = new Set(['(', '[', '{']);
const CLOSES = new Set([')', ']', '}', ',', ';']);

function removal(text, start, end) {
  let lineStart = start;
  while (lineStart > 0 && SPACE.test(text[lineStart - 1])) lineStart--;
  let lineEnd = end;
  while (lineEnd < text.length && SPACE.test(text[lineEnd])) lineEnd++;
  const ownLine = lineStart === 0 || text[lineStart - 1] === '\n';
  const lineEnds =
    lineEnd === text.length ||
    text[lineEnd] === '\n' ||
    text.startsWith('\r\n', lineEnd);
  if (ownLine && lineEnds)
    return [
      [
        lineStart,
        Math.min(text.length, lineEnd + (text[lineEnd] === '\r' ? 2 : 1)),
      ],
      '',
    ];
  if (lineEnds) return [[lineStart, end], ''];
  if (ownLine) return [[start, lineEnd], ''];
  const before = text[lineStart - 1];
  const after = text[lineEnd];
  if (/[\n\r\u2028\u2029]/.test(text.slice(start, end)))
    return [[lineStart, lineEnd], '\n'];
  return [
    [lineStart, lineEnd],
    OPENS.has(before) || CLOSES.has(after) ? '' : ' ',
  ];
}

const allowlist = {
  meta: {
    type: 'suggestion',
    fixable: 'code',
    schema: [
      {
        type: 'object',
        properties: { parties: { type: 'array', items: { type: 'string' } } },
        additionalProperties: false,
      },
    ],
    messages: {
      comment:
        'Comments are deleted. Allowed: a license header, a directive or suppression, `// Issue: <GitHub URL>`, `// External(<party>): <reason>` on at most two lines, `// Safety: <reason>` on at most two lines directly above, or trailing, a non-const type assertion. Say the rest in code: a name, a type, a check.',
      party:
        'External({{party}}) names a party missing from the list in `bunfig.toml` (`comments/allowlist`). An External comment stays only when the code would look wrong without it: add the party to the list in this change, or delete the comment.',
    },
  },
  create(context) {
    const { sourceCode } = context;
    const text = sourceCode.text;
    if (!text.includes('//') && !text.includes('/*')) return {};
    const comments = sourceCode.getAllComments().map((c) => ({ ...c, start: c.start ?? c.range[0], end: c.end ?? c.range[1] }));
    if (comments.length === 0) return {};
    const { keep, unknown } = allowed(
      comments,
      text,
      context.options?.[0]?.parties,
    );
    if (keep.size === comments.length) return {};
    const held = (c) => keep.has(c) || unknown.has(c);
    const containers = [];
    const assertions = [];
    const target = (comment) =>
      containers.find((c) => c.start < comment.start && comment.end < c.end);
    const rangeOf = (node) => {
      if (!node.jsx) return removal(text, node.start, node.end);
      const [range, by] = removal(text, node.start, node.end);
      return by === '' && range[1] > node.end && range[0] <= node.start
        ? [range, by]
        : [[node.start, node.end], ''];
    };
    const report = () => {
      for (const group of safetyGroups(comments, text))
        if (assertions.some((node) => covers(text, group, node)))
          for (const comment of group) keep.add(comment);
      for (const container of containers)
        container.jsx = !comments.some(
          (c) => held(c) && container.start < c.start && c.end < container.end,
        );
      const runs = [];
      const unfixable = [];
      for (const comment of unknown) {
        const party = prose(comment).match(EXTERNAL)?.[1];
        if (party !== undefined)
          context.report({
            loc: comment.loc,
            messageId: 'party',
            data: { party },
          });
      }
      for (const comment of comments) {
        if (held(comment)) continue;
        const holder = target(comment);
        if (holder?.jsx && !holder.safe) {
          unfixable.push(comment);
          continue;
        }
        const node = holder?.jsx ? holder : comment;
        const [[start, end]] = rangeOf(node);
        const last = runs.at(-1);
        const joins =
          last &&
          (last.nodes.includes(node) ||
            (node.jsx && last.nodes[0].jsx
              ? start === last.range[1]
              : !node.jsx && !last.nodes[0].jsx && start <= last.range[1]));
        if (joins) {
          last.range[0] = Math.min(last.range[0], start);
          last.range[1] = Math.max(last.range[1], end);
          last.nodes.push(node);
          last.comments.push(comment);
        } else
          runs.push({
            range: [start, end],
            nodes: [node],
            comments: [comment],
          });
      }
      for (const comment of unfixable)
        context.report({ loc: comment.loc, messageId: 'comment' });
      for (const run of runs) {
        const nodes = [...new Set(run.nodes)];
        const [range, by] =
          nodes.length === 1
            ? rangeOf(nodes[0])
            : nodes[0].jsx
              ? [run.range, '']
              : removal(text, nodes[0].start, nodes.at(-1).end);
        run.comments.forEach((comment, i) =>
          context.report({
            loc: comment.loc,
            messageId: 'comment',
            fix:
              i === 0
                ? (fixer) => fixer.replaceTextRange(range, by)
                : undefined,
          }),
        );
      }
    };
    const visible = (node) => node?.type === 'JSXText' && /\S/.test(node.value);
    const assertion = (node) => {
      if (!isConstAssertion(node)) assertions.push(node);
    };
    return {
      TSAsExpression: assertion,
      TSTypeAssertion: assertion,
      JSXExpressionContainer(node) {
        if (node.expression.type !== 'JSXEmptyExpression') return;
        const siblings = node.parent.children ?? [];
        const at = siblings.indexOf(node);
        containers.push({
          start: node.start ?? node.range[0],
          end: node.end ?? node.range[1],
          safe:
            at === -1 ||
            !(visible(siblings[at - 1]) || visible(siblings[at + 1])),
        });
      },
      'Program:exit': report,
    };
  },
};

export default {
  meta: { name: 'comments' },
  rules: { allowlist },
};
