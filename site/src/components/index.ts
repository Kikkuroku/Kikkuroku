// What the pages of docs/ import as `@components`: they live outside the site, so they reach
// Starlight's components through here.
export {
	Aside,
	Badge,
	Card,
	CardGrid,
	Code,
	FileTree,
	LinkButton,
	LinkCard,
	Steps,
	TabItem,
	Tabs,
} from '@astrojs/starlight/components';
export { default as Crates } from './Crates.astro';
export { default as Flow } from './Flow.astro';
export { default as Gallery } from './Gallery.astro';
export { default as FlowStep } from './FlowStep.astro';
export { default as Legend } from './Legend.astro';
