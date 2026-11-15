// Renders the page's Mermaid diagrams in the site's colours, again whenever the theme changes.

type Mermaid = typeof import('mermaid').default;

const SELECTOR = 'pre.mermaid';
let loading: Promise<Mermaid> | undefined;
// Mermaid finds its drawing by id, so every drawing needs one no earlier drawing had.
let drawn = 0;

const mermaid = () => (loading ??= import('mermaid').then((module) => module.default));

const token = (style: CSSStyleDeclaration, name: string) => style.getPropertyValue(name).trim();

/** Mermaid's base theme, coloured from the Starlight tokens in effect. */
function themeVariables() {
	const style = getComputedStyle(document.documentElement);
	const color = (name: string) => token(style, `--sl-color-${name}`);
	return {
		fontFamily: token(style, '--sl-font'),
		fontSize: '15px',
		background: color('bg'),
		primaryColor: color('bg-nav'),
		primaryTextColor: color('white'),
		primaryBorderColor: color('gray-5'),
		secondaryColor: color('accent-low'),
		tertiaryColor: color('bg-sidebar'),
		lineColor: color('gray-3'),
		textColor: color('white'),
		mainBkg: color('bg-nav'),
		nodeBorder: color('gray-5'),
		clusterBkg: color('bg-sidebar'),
		clusterBorder: color('gray-5'),
		edgeLabelBackground: color('bg'),
		actorBkg: color('accent-low'),
		actorBorder: color('accent'),
		actorTextColor: color('white'),
		actorLineColor: color('gray-4'),
		signalColor: color('gray-2'),
		signalTextColor: color('white'),
		labelBoxBkgColor: color('accent-low'),
		labelBoxBorderColor: color('accent'),
		labelTextColor: color('white'),
		loopTextColor: color('gray-2'),
		noteBkgColor: color('bg-sidebar'),
		noteBorderColor: color('gray-5'),
		noteTextColor: color('gray-2'),
		activationBkgColor: color('accent-low'),
		activationBorderColor: color('accent'),
		sequenceNumberColor: color('black'),
	};
}

/** Shows `diagram` at its full size in a dialog, for diagrams the column shrinks. */
function expandButton(diagram: HTMLElement) {
	const button = document.createElement('button');
	button.type = 'button';
	button.className = 'diagram-expand';
	button.title = 'Show full size';
	button.setAttribute('aria-label', 'Show the diagram full size');
	button.innerHTML =
		'<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/></svg>';
	button.addEventListener('click', () => {
		const drawing = diagram.querySelector('svg');
		if (!drawing) return;
		const copy = drawing.cloneNode(true) as SVGElement;
		copy.style.width = copy.style.maxWidth;
		copy.style.maxWidth = 'none';
		const dialog = document.createElement('dialog');
		dialog.className = 'diagram-dialog';
		const close = document.createElement('button');
		close.type = 'button';
		close.className = 'diagram-close';
		close.textContent = 'Close';
		close.addEventListener('click', () => dialog.close());
		dialog.append(close, copy);
		dialog.addEventListener('click', (event) => event.target === dialog && dialog.close());
		dialog.addEventListener('close', () => dialog.remove());
		document.body.append(dialog);
		dialog.showModal();
	});
	return button;
}

async function render(diagrams: HTMLElement[]) {
	const library = await mermaid();
	library.initialize({
		startOnLoad: false,
		theme: 'base',
		themeVariables: themeVariables(),
		securityLevel: 'strict',
		sequence: {
			mirrorActors: false,
			showSequenceNumbers: true,
			noteAlign: 'left',
			actorMargin: 40,
			width: 130,
			messageFontSize: 15,
			actorFontSize: 15,
			noteFontSize: 14,
		},
		flowchart: { curve: 'basis', padding: 14, nodeSpacing: 40, rankSpacing: 45 },
	});
	for (const diagram of diagrams) {
		diagram.dataset.source ??= diagram.textContent ?? '';
		drawn += 1;
		try {
			const { svg } = await library.render(`diagram-${drawn}`, diagram.dataset.source);
			diagram.innerHTML = svg;
			diagram.append(expandButton(diagram));
			diagram.dataset.rendered = 'true';
		} catch (error) {
			diagram.dataset.rendered = 'failed';
			console.error('A diagram could not be rendered', error);
		}
	}
}

const diagrams = [...document.querySelectorAll<HTMLElement>(SELECTOR)];
if (diagrams.length > 0) {
	const theme = () => document.documentElement.dataset.theme;
	let drawnIn = theme();
	void render(diagrams);
	new MutationObserver(() => {
		if (theme() === drawnIn) return;
		drawnIn = theme();
		void render(diagrams);
	}).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
}
