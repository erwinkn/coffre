const REACT_DOCTOR = {
  repo: 'millionco/react-doctor',
  sha: '04648c5fbb38e45c3b8f252374ecaae65c241dac',
  root: 'packages/oxlint-plugin-react-doctor/src/plugin/rules',
  license:
    'Modified MIT: rewritten from the rule names and their intent, no source read or copied',
};
const LANDMINES = {
  repo: 'interfere-inc/landmines',
  sha: 'abe23a5898f9823eebf57d63a323a5af8883e69b',
  root: 'packages/landmines/src/rules',
  license: 'MIT: rewritten from its documented behaviour',
};

const DOCTOR_PATHS = {
  'pitfalls/no-unguarded-throwing-parse-call': 'correctness',
  'pitfalls/no-nullish-coalescing-arithmetic-precedence': 'correctness',
  'pitfalls/no-path-prefix-containment': 'security',
  'pitfalls/no-impure-call-at-module-scope': 'correctness',
};

const LANDMINES_RULES = ['pitfalls/no-silent-catch'];

const url = ({ repo, sha, root }, path) =>
  `https://github.com/${repo}/blob/${sha}/${root}/${path}.ts`;
const ruleName = (id) => id.slice(id.indexOf('/') + 1);

export const UPSTREAM = Object.freeze({
  ...Object.fromEntries(
    Object.entries(DOCTOR_PATHS).map(([id, path]) => [
      id,
      url(REACT_DOCTOR, path.includes('/') ? path : `${path}/${ruleName(id)}`),
    ]),
  ),
  ...Object.fromEntries(
    LANDMINES_RULES.map((id) => [id, url(LANDMINES, ruleName(id))]),
  ),
});

export const docs = (id, description) => {
  if (!UPSTREAM[id]) throw new Error(`${id} has no upstream entry`);
  return { description, url: UPSTREAM[id] };
};

export const rule = (id, description, messages, create) => ({
  meta: {
    type: 'problem',
    docs: docs(id, description),
    messages: typeof messages === 'string' ? { message: messages } : messages,
  },
  create,
});
