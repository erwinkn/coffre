import type { PluginContext } from '../src/plugins.ts';

function unexpected(): never {
  throw new Error('unexpected plugin context call');
}

export function pluginContext(overrides: Partial<PluginContext> & Pick<PluginContext, 'publicUrl'>): PluginContext {
  return {
    bound: false,
    api: unexpected,
    exchange: unexpected,
    signOut: unexpected,
    use: unexpected,
    held: unexpected,
    expose: unexpected,
    stands: unexpected,
    handle: unexpected,
    workload: unexpected,
    ...overrides,
  };
}
