import path from 'node:path';

/**
 * The repository's web address (`SITE_REPOSITORY`, e.g. `https://github.com/owner/kikkuroku`),
 * which links to source files and edit pages point into; without it they are plain text.
 */
export const repository = process.env.SITE_REPOSITORY?.replace(/\/$/, '') || undefined;

/** The repository's root: the site is built from `site/`, next to `docs/` and `crates/`. */
export const root = path.resolve(process.cwd(), '..');
