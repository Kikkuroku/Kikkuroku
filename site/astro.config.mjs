import { readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { satteri } from '@astrojs/markdown-satteri';
import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';

import { mermaidBlocks, repositoryLinks } from './src/plugins/markdown.mjs';
import { hiddenPages, repository } from './src/site.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const base = process.env.SITE_BASE ?? '/';

/** The sidebar without the pages this build leaves out, and without groups left empty. */
const shown = (items) =>
	items
		.filter((item) => typeof item !== 'string' || !hiddenPages.includes(item))
		.map((item) => (item.items ? { ...item, items: shown(item.items) } : item))
		.filter((item) => !item.items || item.items.length > 0);

// The notes on Keycloak by milestone, M1 to M24: Starlight's `autogenerate` only looks inside
// src/content/docs, and the pages live in the repository's docs/.
const milestone = (name) => Number(/^m(\d+)-/.exec(name)?.[1] ?? 0);
const keycloakNotes = readdirSync(path.join(root, 'docs', 'migration'))
	.filter((file) => /^m\d+-.+\.md$/.test(file))
	.map((file) => file.replace(/\.md$/, ''))
	.sort((a, b) => milestone(a) - milestone(b) || a.localeCompare(b))
	.map((name) => `migration/${name}`);

export default defineConfig({
	site: process.env.SITE_URL,
	base,
	markdown: {
		processor: satteri({
			mdastPlugins: [
				mermaidBlocks(),
				repositoryLinks({
					docs: path.join(root, 'docs'),
					root,
					repository,
					base: base.endsWith('/') ? base : `${base}/`,
					hidden: hiddenPages,
				}),
			],
		}),
	},
	vite: {
		resolve: { alias: { '@components': fileURLToPath(new URL('src/components/index.ts', import.meta.url)) } },
		server: { fs: { allow: [root] } },
	},
	integrations: [
		starlight({
			title: 'Kikkuroku',
			description:
				'Identity and access management in Rust: multi-tenant, OpenID Connect, SAML and brokering, with Keycloak’s concepts and none of its legacy.',
			logo: { light: './src/assets/brand/mark-light.svg', dark: './src/assets/brand/mark-dark.svg' },
			favicon: '/favicon.svg',
			social: repository ? [{ icon: 'github', label: 'GitHub', href: repository }] : [],
			editLink: repository ? { baseUrl: `${repository}/edit/main/site/` } : {},
			customCss: [
				'@fontsource-variable/inter',
				'@fontsource-variable/jetbrains-mono',
				'./src/styles/theme.css',
			],
			components: { Head: './src/components/Head.astro' },
			// The pages live in the repository's docs/, outside src/content/docs.
			markdown: { processedDirs: ['../docs'] },
			sidebar: shown([
				{ label: 'Start here', items: ['start/overview', 'start/concepts'] },
				{
					label: 'Set up',
					items: [
						'start/configuration',
						'start/features',
						{ label: 'Configuration reference', link: '/reference/configuration/' },
					],
				},
				{
					label: 'How it works',
					items: ['how-it-works/browser-login', 'how-it-works/data-and-caching'],
				},
				{
					label: 'Running Kikkuroku',
					items: [
						'authentication',
						'sessions',
						'connections',
						'logging',
						'cryptography',
						'data-protection',
					],
				},
				{
					label: 'Customize',
					items: [
						'customize/login-pages',
						'customize/extensions',
						'customize/extension-examples',
						{ slug: 'extensions', label: 'Writing extensions' },
					],
				},
				{ label: 'Applications', items: ['migrating-applications'] },
				{ label: 'Security', items: ['security-checklist', 'threat-model', 'supply-chain'] },
				{ label: 'Project', items: ['stability', 'testing', 'releasing'] },
				{
					label: 'Differences to Keycloak',
					collapsed: true,
					items: ['migration', ...keycloakNotes],
				},
				{
					label: 'Reference',
					items: [
						{ label: 'Configuration', link: '/reference/configuration/' },
						'reference/api',
					],
				},
			]),
		}),
	],
});
