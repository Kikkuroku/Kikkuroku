import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { satteri } from '@astrojs/markdown-satteri';
import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';

import { mermaidBlocks, repositoryLinks } from './src/plugins/markdown.mjs';
import { repository } from './src/site.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const base = process.env.SITE_BASE ?? '/';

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
			sidebar: [
				{ label: 'Start here', items: ['start/overview', 'start/concepts'] },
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
				{ label: 'Extending', items: ['extensions'] },
				{ label: 'Applications', items: ['migrating-applications'] },
				{
					label: 'Security',
					items: ['security-checklist', 'threat-model', 'supply-chain', 'testing', 'stability'],
				},
				{
					label: 'Differences to Keycloak',
					collapsed: true,
					items: [{ autogenerate: { directory: 'migration' } }],
				},
				{ label: 'Reference', items: ['reference/api'] },
			],
		}),
	],
});
