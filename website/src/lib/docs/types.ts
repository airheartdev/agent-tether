export interface DocLink {
	slug: string;
	title: string;
}
export interface DocGroup {
	title: string;
	docs: DocLink[];
}
export interface Heading {
	id: string;
	text: string;
	depth: number;
}
export interface Doc extends DocLink {
	description: string;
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
