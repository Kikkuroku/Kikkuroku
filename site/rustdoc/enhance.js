// Kikkuroku's additions to rustdoc pages: tabs back to the guides at the top of the sidebar, and
// Rust's keywords coloured in declarations and signatures, which rustdoc leaves plain.
(() => {
	const base = document.currentScript?.dataset.base ?? '/';
	const keywords =
		/\b(pub|crate|fn|async|const|unsafe|extern|struct|enum|union|trait|impl|type|where|for|mut|dyn|static|use|mod|self|Self|super|ref|move|as|in)\b/g;
	const mark = `<svg viewBox="4 8 112 100" aria-hidden="true"><path d="M8 24 Q60 12 112 24 L112 35 Q60 25 8 35 Z" fill="currentColor"/><rect x="22" y="45" width="76" height="8" rx="1" fill="currentColor"/><rect x="30" y="34" width="10" height="78" rx="1" fill="currentColor"/><rect x="80" y="34" width="10" height="78" rx="1" fill="currentColor"/></svg>`;

	function tabs() {
		const sidebar = document.querySelector('nav.sidebar');
		if (!sidebar || sidebar.querySelector('.kk-tabs')) return;
		const nav = document.createElement('div');
		nav.className = 'kk-tabs';
		nav.innerHTML = `<a href="${base}">${mark}Guides</a><a href="${base}reference/api/" aria-current="page">API</a>`;
		sidebar.prepend(nav);
	}

	function colour(root) {
		const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
		const texts = [];
		for (let node = walker.nextNode(); node; node = walker.nextNode()) {
			if (!node.parentElement?.closest('a, .comment, .kk-keyword')) texts.push(node);
		}
		for (const text of texts) {
			const value = text.nodeValue ?? '';
			if (!keywords.test(value)) continue;
			keywords.lastIndex = 0;
			const fragment = document.createDocumentFragment();
			let last = 0;
			for (const match of value.matchAll(keywords)) {
				fragment.append(value.slice(last, match.index));
				const word = document.createElement('span');
				word.className = 'kk-keyword';
				word.textContent = match[0];
				fragment.append(word);
				last = (match.index ?? 0) + match[0].length;
			}
			fragment.append(value.slice(last));
			text.replaceWith(fragment);
		}
	}

	function enhance() {
		tabs();
		document.querySelectorAll('.code-header, pre.item-decl code').forEach(colour);
	}

	if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', enhance);
	else enhance();
})();
