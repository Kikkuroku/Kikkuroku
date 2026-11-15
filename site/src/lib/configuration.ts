// The configuration reference, read from the JSON Schema `kc-server config-schema` prints
// (docs/reference/configuration.schema.json): sections, their settings, and the choices
// some settings offer.

type Json = string | number | boolean | null | Json[] | { [key: string]: Json };

export interface Schema {
	type?: string | string[];
	description?: string;
	default?: Json;
	const?: Json;
	format?: string;
	minimum?: number;
	properties?: Record<string, Schema>;
	required?: string[];
	items?: Schema;
	uniqueItems?: boolean;
	additionalProperties?: Schema | boolean;
	oneOf?: Schema[];
	anyOf?: Schema[];
	'x-secret'?: boolean;
}

/** A value a setting may take, as `oneOf` constants list them. */
export interface Value {
	value: string;
	description: string;
}

/** One of the shapes a setting may take, e.g. a storage kind or a key's source. */
export interface Choice {
	/** The tag that picks it (`kind = "postgres"`), or its only property (`file`). */
	label: string;
	description: string;
	group: Group;
}

export interface Setting {
	kind: 'setting';
	path: string[];
	description: string;
	type: string;
	default?: Json;
	required: boolean;
	secret: boolean;
	values: Value[];
	env?: string;
}

/** Settings that belong together: a section, a nested table, or a choice's settings. */
export interface Group {
	kind: 'group';
	path: string[];
	description: string;
	/** Off unless set: the configuration may leave the whole group out. */
	optional: boolean;
	/** Off by default: unset unless the configuration sets it. */
	offByDefault: boolean;
	entries: (Setting | Group)[];
	choices: Choice[];
}

const ENV_PREFIX = 'KC_';
const ENV_SEPARATOR = '__';
const NULL = 'null';

const nonNull = (schema: Schema) =>
	![schema.type].flat().every((type) => type === NULL) || schema.properties !== undefined;

/** `schema` without the `null` that makes it optional, branches of unions merged in. */
function unwrapped(schema: Schema): { schema: Schema; optional: boolean } {
	const branches = schema.anyOf?.filter(nonNull);
	if (branches && branches.length === 1 && schema.anyOf?.length === 2) {
		const inner = unwrapped({ ...branches[0], description: schema.description ?? branches[0].description });
		return { schema: { ...inner.schema, default: schema.default }, optional: true };
	}
	const types = [schema.type].flat().filter((type): type is string => type !== undefined);
	if (types.includes(NULL)) {
		const rest = types.filter((type) => type !== NULL);
		return { schema: { ...schema, type: rest.length === 1 ? rest[0] : rest }, optional: true };
	}
	return { schema, optional: false };
}

const isConstants = (branches: Schema[]) => branches.every((branch) => branch.const !== undefined);

const isGroup = (schema: Schema) =>
	schema.properties !== undefined && Object.keys(schema.properties).length > 0;

/** The shapes a setting may take, when it is a choice between groups of settings. */
function choicesOf(schema: Schema): Schema[] {
	const branches = (schema.oneOf ?? schema.anyOf ?? []).filter(nonNull);
	return branches.length > 1 && !isConstants(branches) && branches.some(isGroup) ? branches : [];
}

/** What a value of `schema` is, in words. */
export function typeOf(schema: Schema): string {
	const branches = (schema.oneOf ?? schema.anyOf ?? []).filter(nonNull);
	if (branches.length > 0) {
		if (isConstants(branches)) return 'one of the values below';
		return branches.map(typeOf).join(' or ');
	}
	if (schema.const !== undefined) return JSON.stringify(schema.const);
	const type = [schema.type].flat().find((name) => name !== NULL);
	switch (type) {
		case 'string':
			return schema.format === 'uri' ? 'URL' : 'text';
		case 'integer':
			return schema.minimum !== undefined && schema.minimum > 0
				? `whole number, at least ${schema.minimum}`
				: 'whole number';
		case 'number':
			return 'number';
		case 'boolean':
			return 'true or false';
		case 'array':
			return `${schema.uniqueItems ? 'set' : 'list'} of ${schema.items ? typeOf(schema.items) : 'values'}`;
		case 'object':
			return typeof schema.additionalProperties === 'object'
				? `table of names to ${typeOf(schema.additionalProperties)}`
				: 'table';
		default:
			return 'value';
	}
}

const envOf = (path: string[]) =>
	ENV_PREFIX + path.map((part) => part.toUpperCase()).join(ENV_SEPARATOR);

function valuesOf(schema: Schema): Value[] {
	const branches = (schema.oneOf ?? schema.anyOf ?? []).filter(nonNull);
	return isConstants(branches)
		? branches.map((branch) => ({ value: String(branch.const), description: branch.description ?? '' }))
		: branches.flatMap(valuesOf);
}

/** The label of a choice: its tag's value, or the name of its only setting. */
function labelOf(branch: Schema): string {
	const properties = Object.entries(branch.properties ?? {});
	const tag = properties.find(([, property]) => property.const !== undefined);
	if (tag) return `${tag[0]} = "${String(tag[1].const)}"`;
	return properties.map(([name]) => name).join(', ') || typeOf(branch);
}

/** Two schemas that describe the same values, descriptions and defaults aside. */
function sameShape(a: Schema, b: Schema): boolean {
	const shape = (schema: unknown): unknown =>
		Array.isArray(schema)
			? schema.map(shape)
			: schema && typeof schema === 'object'
				? Object.fromEntries(
						Object.entries(schema)
							.filter(([key]) => key !== 'description' && key !== 'default')
							.map(([key, value]) => [key, shape(value)]),
					)
				: schema;
	return JSON.stringify(shape(a)) === JSON.stringify(shape(b));
}

/** A list whose entries have the settings of a sibling, as one setting pointing at it. */
function listLike(property: Schema, path: string[], siblings: [string, Schema][]): Setting | undefined {
	const items = property.items;
	if (!items) return undefined;
	const twin = siblings.find(([, sibling]) => sibling !== property && sameShape(unwrapped(sibling).schema, items));
	if (!twin) return undefined;
	return {
		kind: 'setting',
		path,
		description: property.description ?? '',
		type: `list of tables with the settings of ${[...path.slice(0, -1), twin[0]].join('.')}`,
		default: property.default,
		required: false,
		secret: false,
		values: [],
	};
}

/** The settings of the object `schema` at `path`; `listed` once inside a list of tables. */
function groupOf(schema: Schema, path: string[], optional: boolean, listed: boolean): Group {
	const required = new Set(schema.required ?? []);
	const properties = Object.entries(schema.properties ?? {});
	const entries = properties
		.filter(([, property]) => property.const === undefined)
		.map(
			([name, property]) =>
				listLike(property, [...path, name], properties) ??
				entryOf(property, [...path, name], required.has(name), listed),
		);
	return {
		kind: 'group',
		path,
		description: schema.description ?? '',
		optional,
		offByDefault: optional && schema.default === null,
		entries,
		choices: choicesOf(schema).map((branch) => ({
			label: labelOf(branch),
			description: branch.description ?? '',
			group: groupOf(branch, path, false, listed),
		})),
	};
}

function entryOf(raw: Schema, path: string[], required: boolean, listed: boolean): Setting | Group {
	const { schema, optional } = unwrapped(raw);
	if (isGroup(schema) && !schema.oneOf && !schema.anyOf) return groupOf(schema, path, optional, listed);
	if (choicesOf(schema).length > 0) {
		return {
			...groupOf({ ...schema, properties: {} }, path, optional, listed),
			choices: choicesOf(schema).map((branch) => ({
				label: labelOf(branch),
				description: branch.description ?? '',
				group: groupOf(branch, path, false, listed),
			})),
		};
	}
	const items = schema.items && isGroup(schema.items) ? schema.items : undefined;
	if (items) {
		return {
			...groupOf(items, [...path.slice(0, -1), `${path.at(-1)}[]`], optional, true),
			description: schema.description ?? '',
		};
	}
	return {
		kind: 'setting',
		path,
		description: schema.description ?? '',
		type: typeOf(schema),
		default: schema.default,
		required: required && !optional && schema.default === undefined,
		secret: schema['x-secret'] === true,
		values: valuesOf(schema),
		env: listed ? undefined : envOf(path),
	};
}

/** The configuration's sections: its top-level settings, groups first. */
export function sectionsOf(root: Schema): Group[] {
	const top = groupOf(root, [], false, false);
	const loose = top.entries.filter((entry): entry is Setting => entry.kind === 'setting');
	const groups = top.entries.filter((entry): entry is Group => entry.kind === 'group');
	const general: Group = {
		kind: 'group',
		path: [],
		description: 'Settings outside any section.',
		optional: false,
		offByDefault: false,
		entries: loose,
		choices: [],
	};
	return loose.length > 0 ? [...groups, general] : groups;
}

/** A value as the configuration file writes it. */
export function written(value: Json | undefined): string | undefined {
	if (value === undefined) return undefined;
	if (value === null) return 'unset';
	if (Array.isArray(value) && value.length === 0) return 'none';
	if (typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === 0) return 'none';
	return JSON.stringify(value);
}

const escape = (text: string) =>
	text.replace(/[&<>"]/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[char] ?? char);

/** A description as HTML: its `code` spans kept, its line breaks joined. */
export function described(text: string): string {
	return escape(text.replace(/\s*\n\s*/g, ' '))
		.replace(/`([^`]+)`/g, '<code>$1</code>');
}
