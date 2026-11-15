import { defineCollection } from 'astro:content';
import { glob } from 'astro/loaders';
import { docsSchema } from '@astrojs/starlight/schema';

import { hiddenPages } from './site.mjs';

// The pages are the repository's `docs/`, so they stay readable on GitHub as well; a public
// build leaves the internal ones out.
export const collections = {
	docs: defineCollection({
		loader: glob({
			base: '../docs',
			pattern: ['**/[^_]*.{md,mdx}', ...hiddenPages.map((page) => `!${page}.{md,mdx}`)],
		}),
		schema: docsSchema(),
	}),
};
