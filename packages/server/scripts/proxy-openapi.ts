// node --conditions=coffre:source packages/server/scripts/proxy-openapi.ts [--check]
import { readFileSync, writeFileSync } from 'node:fs';
import { CREDENTIAL_NAME } from '@coffre/core/identity';
import { z } from 'zod';
import { definitionSchema } from '../src/plugins/definition.ts';

const digest = { type: 'string', pattern: '^[0-9a-f]{64}$' };
const name = { type: 'string', pattern: CREDENTIAL_NAME.source };
const definition = { $ref: '#/components/schemas/Definition' };
const date = { type: 'string', format: 'date-time' };
const nullable = (schema: object) => ({ anyOf: [schema, { type: 'null' }] });
const object = (properties: Record<string, unknown>) => ({ type: 'object', additionalProperties: false, required: Object.keys(properties), properties });
const json = (schema: object) => ({ 'application/json': { schema } });
const saved = { name, savedAt: date, digest };
function operation(operationId: string, result: object, body?: object, extraResponses?: object) {
  return {
    operationId, description: 'Requires an instance Owner on a browser or CLI session.',
    ...(body ? { requestBody: { required: true, content: json(body) } } : {}),
    responses: {
      '200': { description: 'Success', content: json(result) },
      '401': { description: 'Authentication required' },
      '403': { description: 'Owner session required' },
      ...extraResponses,
      ...(body ? { '400': { description: 'Invalid request' }, '409': { description: 'Stale digest or conflicting route' } } : {}),
    },
  };
}

const document = {
  openapi: '3.1.0',
  info: { title: 'Coffre proxy routes', version: '1' },
  components: { schemas: { Definition: z.toJSONSchema(definitionSchema, { io: 'input' }) },
    securitySchemes: { bearer: { type: 'http', scheme: 'bearer' }, session: { type: 'apiKey', in: 'cookie', name: '__Host-coffre_session' } } },
  security: [{ bearer: [] }, { session: [] }],
  paths: {
    '/api/proxy': { get: operation('listProxyRoutes', object({ digest, routes: { type: 'array', items: object({
      name, kind: { enum: definitionSchema.options.map((option) => option.shape.kind.value) }, source: { enum: ['code', 'database'] },
      definition, digest: nullable(digest), savedBy: nullable({ type: 'string' }), savedAt: nullable(date),
    }) } })) },
    '/api/proxy/{name}': {
      parameters: [{ name: 'name', in: 'path', required: true, schema: name }],
      put: operation('saveProxyRoute', object({ ...saved, routeDigest: digest }), object({ digest, definition })),
      delete: operation('deleteProxyRoute', object(saved), object({ digest }), { '404': { description: 'Unknown route' } }),
    },
  },
};
const file = new URL('../proxy.openapi.json', import.meta.url);
const rendered = JSON.stringify(document, null, 2) + '\n';
if (process.argv.includes('--check')) {
  if (readFileSync(file, 'utf8') !== rendered) throw new Error('regenerate proxy.openapi.json with packages/server/scripts/proxy-openapi.ts');
} else writeFileSync(file, rendered);
