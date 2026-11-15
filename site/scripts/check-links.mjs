// Fails when a page of the built site links to a page or a heading that does not exist.
import { existsSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';

const dist = path.resolve(process.argv[2] ?? 'dist');
const base = (process.env.SITE_BASE ?? '/').replace(/\/?$/, '/');
const skipped = [/^api\//, /^_astro\//, /^pagefind\//];

// The rustdoc below api/ links within itself; only the site's links into it are checked.
const pages = async (dir) =>
	(await readdir(dir, { recursive: true }))
		.filter((file) => file.endsWith('.html') && !file.startsWith(`api${path.sep}`))
		.map((file) => path.join(dir, file));

const attributes = (html, name) =>
	[...html.matchAll(new RegExp(`\\s${name}="([^"]*)"`, 'g'))].map((match) => match[1]);

const route = (file) =>
	'/' + path.relative(dist, file).replace(/\\/g, '/').replace(/index\.html$/, '').replace(/\.html$/, '/');

const files = await pages(dist);
const ids = new Map();
const links = [];
for (const file of files) {
	const html = await readFile(file, 'utf8');
	const page = route(file);
	ids.set(page, new Set(attributes(html, 'id')));
	for (const href of attributes(html, 'href')) links.push({ page, href });
}

const problems = [];
for (const { page, href } of links) {
	if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith('//')) continue;
	const url = new URL(href, `https://site${base}${page.slice(1)}`);
	if (url.host !== 'site') continue;
	if (!url.pathname.startsWith(base)) {
		problems.push(`${page}: ${href} - outside the site's base ${base}`);
		continue;
	}
	const target = '/' + decodeURI(url.pathname.slice(base.length));
	if (/^\/api\/.+\.html$/.test(target)) {
		if (!existsSync(path.join(dist, target))) problems.push(`${page}: ${href} - not built`);
		continue;
	}
	if (skipped.some((pattern) => pattern.test(target.slice(1))) || path.extname(target)) continue;
	const known = ids.get(target.endsWith('/') ? target : `${target}/`);
	if (!known) problems.push(`${page}: ${href} - no such page`);
	else if (url.hash && !known.has(decodeURIComponent(url.hash.slice(1))))
		problems.push(`${page}: ${href} - no such heading`);
}

if (problems.length > 0) {
	console.error([...new Set(problems)].join('\n'));
	console.error(`\n${problems.length} broken links`);
	process.exit(1);
}
console.log(`Links: ${links.length} checked in ${files.length} pages, none broken.`);
