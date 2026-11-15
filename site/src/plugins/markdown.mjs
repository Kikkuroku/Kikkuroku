import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCHEME = /^[a-z][a-z0-9+.-]*:/i;
const PAGE = /\.mdx?$/;
const INDEX = /(^|\/)(index|readme)$/i;

const escapeHtml = (text) =>
	text.replace(/[&<>]/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[char]);

/** Turns ```mermaid blocks into `<pre class="mermaid">`, which `diagrams.ts` renders. */
export const mermaidBlocks = () => ({
	name: 'mermaid-blocks',
	code(node) {
		if (node.lang !== 'mermaid') return;
		return { type: 'html', value: `<pre class="mermaid">${escapeHtml(node.value)}</pre>` };
	},
});

/**
 * Keeps the links of `docs/` working on the site: a relative link to another page becomes the
 * page's URL, and one to any other file of the repository its URL in the repository (plain text
 * when the site knows no repository). The Markdown stays readable on GitHub, where the relative
 * links already work. A link to a missing file fails the build.
 */
export const repositoryLinks = ({ docs, root, repository, base, hidden = [] }) => {
	const rewrite = (url, file) => {
		if (!url || SCHEME.test(url) || url.startsWith('#') || url.startsWith('//')) return;
		if (url.startsWith('/')) return base === '/' ? undefined : `${base}${url.slice(1)}`;
		const [target, hash] = url.split('#');
		const resolved = path.resolve(path.dirname(file), target);
		if (!existsSync(resolved)) throw new Error(`${file} links to ${url}, which does not exist`);
		const page = path.relative(docs, resolved);
		const fragment = hash ? `#${hash}` : '';
		if (!page.startsWith('..') && PAGE.test(page)) {
			const slug = page.replace(PAGE, '').toLowerCase().replace(INDEX, '$1').replace(/\/$/, '');
			if (hidden.includes(slug)) return null;
			return `${base}${slug}${slug ? '/' : ''}${fragment}`;
		}
		return repository ? `${repository}/blob/main/${path.relative(root, resolved)}${fragment}` : null;
	};
	const visit = (node, context) => {
		if (!context.fileURL) return;
		const url = rewrite(node.url, fileURLToPath(context.fileURL));
		if (url) context.setProperty(node, 'url', url);
		else if (url === null && node.type === 'link') context.replaceNode(node, node.children);
	};
	return { name: 'repository-links', link: visit, definition: visit };
};
