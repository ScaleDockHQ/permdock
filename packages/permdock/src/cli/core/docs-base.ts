/**
 * Where the CLI docs live. A module of its own, so error output and the RLS SQL
 * entry can link to the docs without importing the command table in
 * `manifest.ts`, whose dynamic imports reach every command.
 */
export const DOCS_BASE = "https://permdock.com/docs/cli";
