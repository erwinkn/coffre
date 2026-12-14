import { defineConfig } from 'tsdown';

// One entry per subpath in `exports`; what they share becomes chunks.
export default defineConfig({
  entry: {
    access: 'src/access.ts',
    audit: 'src/audit/chain.ts',
    brands: 'src/brands.ts',
    dotenv: 'src/dotenv.ts',
    encoding: 'src/encoding.ts',
    envelope: 'src/envelope.ts',
    errors: 'src/errors.ts',
    identity: 'src/identity/index.ts',
    kek: 'src/kek/index.ts',
    // 0.16's log: the Merkle tree and its tiles, for the signer, the server and the CLI.
    log: 'src/log/index.ts',
    // MCP's scopes and client rules, for the server and the consent page.
    mcp: 'src/mcp.ts',
    passkeys: 'src/passkeys.ts',
    // Passkeys' rules and names alone, for the pages: none of the challenges' crypto.
    'passkey-policy': 'src/passkey-policy.ts',
    pages: 'src/pages.ts',
    // How a generated value is made, for the pages, the CLI and the server's checks.
    recipe: 'src/recipe.ts',
    schemas: 'src/schemas.ts',
    vault: 'src/vault.ts',
    // Trust bindings' rules alone, for the pages and the CLI: none of sign-in's own code.
    workloads: 'src/identity/workloads.ts',
  },
  platform: 'node',
  dts: true,
  fixedExtension: false,
});
