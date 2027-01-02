export interface DocLink {
	slug: string;
	title: string;
}
export interface DocGroup {
	title: string;
	docs: (DocLink & { about: string })[];
}
export interface Heading {
	id: string;
	text: string;
	depth: number;
}
export interface Doc extends DocLink {
	description: string;
	/** The page's title and everything before its first section. */
	intro: string;
	/** The sections. */
	html: string;
	toc: Heading[];
	prev?: DocLink;
	next?: DocLink;
	/** The page's Markdown on GitHub. */
	source: string;
}
export interface SearchEntry {
	slug: string;
	id: string;
	title: string;
	heading: string;
	text: string;
}
