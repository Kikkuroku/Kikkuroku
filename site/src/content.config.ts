import { defineCollection } from 'astro:content';
import { glob } from 'astro/loaders';
import { docsSchema } from '@astrojs/starlight/schema';

// The pages are the repository's `docs/`, so they stay readable on GitHub as well.
export const collections = {
	docs: defineCollection({
		loader: glob({ base: '../docs', pattern: '**/[^_]*.{md,mdx}' }),
		schema: docsSchema(),
	}),
};
