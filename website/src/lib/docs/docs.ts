import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { posix, resolve as resolvePath } from 'node:path';
import GithubSlugger from 'github-slugger';
import { Marked, type Token, type Tokens } from 'marked';
import { escape, highlight } from './highlight.ts';
import { manifest as siteManifest, type ManifestGroup } from './manifest.ts';
import type { Doc, DocGroup, Heading, SearchEntry } from './types.ts';

const REPO = 'https://github.com/airheartdev/agent-tether';

export interface Docs {
	listDocs(): DocGroup[];
	loadDoc(slug: string): Promise<Doc>;
	searchIndex(): SearchEntry[];
	/** The release tag that the install commands name. */
	release(): string;
	/** The README's example for each language, colored. */
	appExamples(): Promise<{ language: string; html: string }[]>;
	/** The quickstart's commands that get the source and build the image. */
	buildCommands(): string;
}

/** The text of inline Markdown, without its markup. */
function plain(tokens: Token[] | undefined): string {
	return (tokens ?? [])
		.map((token) => {
			if (token.type === 'br') return ' ';
			if ('tokens' in token && token.tokens) return plain(token.tokens);
			return 'text' in token ? String(token.text) : '';
		})
		.join('');
}

/** The text of a block and everything inside it. */
function blockText(token: Token): string {
	if (token.type === 'table') {
		const table = token as Tokens.Table;
		return [table.header, ...table.rows].flat().map((cell) => plain(cell.tokens)).join(' ');
	}
	if (token.type === 'list') {
		return (token as Tokens.List).items.map((item) => item.tokens.map(blockText).join(' ')).join(' ');
	}
	if (token.type === 'blockquote') return (token.tokens ?? []).map(blockText).join(' ').replace(/^\[!\w+\]\s*/, '');
	return 'tokens' in token && token.tokens ? plain(token.tokens) : 'text' in token ? String(token.text) : '';
}

interface Page {
	slug: string;
	title: string;
	file: string;
	tokens: Token[];
	headings: Map<Token, Heading>;
	ids: Set<string>;
}

/**
 * Reads the repository's Markdown. An unlisted page throws here. A link to nothing,
 * an unsafe link, and commands that name two releases throw when a page needs them.
 */
export function createDocs(root: string, base: string, manifest: ManifestGroup[] = siteManifest): Docs {
	const parser = new Marked({ gfm: true });
	const read = (file: string) => readFileSync(resolvePath(root, file), 'utf8');
	const entries = manifest.flatMap((group) => group.docs);

	const listed = new Set(entries.map((entry) => entry.file));
	for (const name of readdirSync(resolvePath(root, 'docs'))) {
		if (name.endsWith('.md') && !listed.has(`docs/${name}`)) {
			throw new Error(`docs/${name} is not in the site's manifest`);
		}
	}

	const pages = new Map<string, Page>();
	for (const entry of entries) {
		const tokens = parser.lexer(read(entry.file));
		const slugger = new GithubSlugger();
		const headings = new Map<Token, Heading>();
		for (const token of tokens) {
			if (token.type !== 'heading') continue;
			const text = plain(token.tokens);
			headings.set(token, { id: slugger.slug(text), text, depth: (token as Tokens.Heading).depth });
		}
		const ids = new Set([...headings.values()].map((heading) => heading.id));
		pages.set(entry.slug, { ...entry, tokens, headings, ids });
	}
	const byFile = new Map([...pages.values()].map((page) => [page.file, page]));

	function link(from: Page, href: string): string {
		if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith('//')) {
			if (!/^(https:\/\/|mailto:)/i.test(href)) throw new Error(`${from.file}: link ${href} is not allowed`);
			return href;
		}
		const [path = '', hash] = href.split('#', 2);
		const file = path ? posix.normalize(posix.join(posix.dirname(from.file), path)) : from.file;
		const page = byFile.get(file.replace(/\/$/, ''));
		if (page) {
			if (hash !== undefined && !page.ids.has(hash)) throw new Error(`${from.file}: link ${href} has no such heading`);
			const anchor = hash === undefined ? '' : `#${hash}`;
			return page === from && anchor ? anchor : `${base}/docs/${page.slug}/${anchor}`;
		}
		if (file.startsWith('..') || !existsSync(resolvePath(root, file))) {
			throw new Error(`${from.file}: link ${href} points to nothing`);
		}
		const kind = statSync(resolvePath(root, file)).isDirectory() ? 'tree' : 'blob';
		return `${REPO}/${kind}/main/${file.replace(/\/$/, '')}${hash === undefined ? '' : `#${hash}`}`;
	}

	async function render(page: Page): Promise<[intro: string, sections: string]> {
		const code = new Map<Token, string>();
		const jobs: Promise<void>[] = [];
		parser.walkTokens(page.tokens, (token) => {
			if (token.type !== 'code') return;
			const { text, lang = '' } = token as Tokens.Code;
			jobs.push(highlight(text, lang).then((html) => void code.set(token, html)));
		});
		await Promise.all(jobs);

		let tables = 0;
		const alert = /^\[!(NOTE|IMPORTANT|WARNING)\]\n?/;
		const renderer = new Marked({
			gfm: true,
			renderer: {
				html: ({ text }) => escape(text),
				image: ({ href }) => {
					throw new Error(`${page.file}: image ${href} is not supported`);
				},
				heading(token) {
					const inner = this.parser.parseInline(token.tokens);
					const heading = page.headings.get(token);
					if (!heading) return `<h${token.depth}>${inner}</h${token.depth}>\n`;
					const anchor =
						token.depth === 1 ? '' : ` <a class="anchor" href="#${heading.id}" aria-label="Link to ${escape(heading.text)}">#</a>`;
					return `<h${token.depth} id="${heading.id}">${inner}${anchor}</h${token.depth}>\n`;
				},
				// GitHub's alerts: a quote whose first line is [!NOTE], [!IMPORTANT] or [!WARNING].
				blockquote(token) {
					const first = token.tokens[0];
					const kind = first?.type === 'paragraph' ? alert.exec(first.text)?.[1] : undefined;
					if (!kind) return `<blockquote>${this.parser.parse(token.tokens)}</blockquote>\n`;
					const label = kind[0] + kind.slice(1).toLowerCase();
					const inner = this.parser.parse(new Marked({ gfm: true }).lexer(token.text.replace(alert, '')));
					return `<div class="alert ${kind.toLowerCase()}"><p class="label">${label}</p>${inner}</div>\n`;
				},
				link(token) {
					return `<a href="${escape(link(page, token.href))}">${this.parser.parseInline(token.tokens)}</a>`;
				},
				code: (token) =>
					`<div class="code"><pre tabindex="0"><code>${code.get(token) ?? escape(token.text)}</code></pre><button class="copy" type="button" hidden>Copy</button></div>\n`,
				table(token) {
					const cell = (tag: string, c: Tokens.TableCell) => `<${tag}>${this.parser.parseInline(c.tokens)}</${tag}>`;
					const head = token.header.map((c) => cell('th', c)).join('');
					const body = token.rows.map((row) => `<tr>${row.map((c) => cell('td', c)).join('')}</tr>`).join('');
					// A table can scroll sideways, so it takes focus and needs a name of its own.
					const name = escape(`Table ${++tables}: ${token.header.map((c) => plain(c.tokens)).join(', ')}`);
					return `<div class="table" role="region" aria-label="${name}" tabindex="0"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>\n`;
				}
			}
		});
		const cut = page.tokens.findIndex((token) => page.headings.get(token)?.depth === 2);
		const [intro, sections] = cut < 0 ? [page.tokens, []] : [page.tokens.slice(0, cut), page.tokens.slice(cut)];
		return [renderer.parser(intro), renderer.parser(sections)];
	}

	return {
		listDocs: () =>
			manifest.map(({ title, docs }) => ({ title, docs: docs.map(({ slug, title, about }) => ({ slug, title, about })) })),

		async loadDoc(slug) {
			const page = pages.get(slug);
			if (!page) throw new Error(`no page named ${slug}`);
			const at = entries.findIndex((entry) => entry.slug === slug);
			const near = (entry?: { slug: string; title: string }) => entry && { slug: entry.slug, title: entry.title };
			const [intro, html] = await render(page);
			const headings = [...page.headings.values()];
			const sections = headings.filter(({ depth }) => depth === 2);
			const both = headings.filter(({ depth }) => depth === 2 || depth === 3);
			const first = page.tokens.find((token) => token.type === 'paragraph');
			return {
				slug,
				title: page.title,
				description: first ? plain((first as Tokens.Paragraph).tokens).replace(/\s+/g, ' ').slice(0, 200) : '',
				intro,
				html,
				// A long list does not help anyone find a section.
				toc: both.length > 24 ? sections : both,
				prev: near(entries[at - 1]),
				next: near(entries[at + 1]),
				source: `${REPO}/blob/main/${page.file}`
			};
		},

		searchIndex() {
			const index: SearchEntry[] = [];
			for (const page of pages.values()) {
				let entry: SearchEntry = { slug: page.slug, id: '', title: page.title, heading: page.title, text: '' };
				index.push(entry);
				for (const token of page.tokens) {
					const heading = page.headings.get(token);
					if (heading && heading.depth > 1) {
						entry = { slug: page.slug, id: heading.id, title: page.title, heading: heading.text, text: '' };
						index.push(entry);
					} else if (!heading) {
						entry.text = `${entry.text} ${blockText(token)}`.replace(/\s+/g, ' ').trim();
					}
				}
			}
			return index;
		},

		release() {
			const clone = /git clone --branch (v\S+)/;
			for (const file of ['README.md', 'docs/quickstart.md']) {
				if (!clone.test(read(file))) throw new Error(`${file} names no release tag in its clone command`);
			}
			// Commands name the release. Prose may name an older one.
			const named = /(?:--branch |agent-tether@|--release-tag |refs\/tags\/)(v\d[\w.-]*)/g;
			const tags = new Set(
				['README.md', ...entries.map(({ file }) => file)].flatMap((file) => [...read(file).matchAll(named)].map((match) => match[1]!))
			);
			if (tags.size !== 1) throw new Error(`the commands name different releases: ${[...tags].join(', ')}`);
			return [...tags][0]!;
		},

		appExamples() {
			const section = read('README.md').split('\n## Add it to your app\n')[1]?.split('\n## ')[0] ?? '';
			return Promise.all(
				['Go', 'Python', 'TypeScript'].map(async (language) => {
					const lang = language.toLowerCase();
					const code = new RegExp('```' + lang + '\\n([\\s\\S]*?)\\n```').exec(section)?.[1];
					if (!code) throw new Error(`README.md: "Add it to your app" has no ${language} example`);
					return { language, html: await highlight(code, lang) };
				})
			);
		},

		buildCommands() {
			const section = read('docs/quickstart.md').split('\n## Build the image\n')[1]?.split('\n## ')[0] ?? '';
			const blocks = [...section.matchAll(/```sh\n([\s\S]*?)\n```/g)].map((match) => match[1]!);
			if (blocks.length !== 2) throw new Error('docs/quickstart.md: "Build the image" must hold two command blocks');
			return blocks.join('\n');
		}
	};
}
