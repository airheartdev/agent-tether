import { createCssVariablesTheme, createHighlighter, type Highlighter } from 'shiki';

const LANGS = ['sh', 'go', 'json', 'python', 'typescript'];
let highlighter: Promise<Highlighter> | undefined;

export const escape = (text: string) =>
	text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/**
 * Colors code with classes. Shiki writes style attributes, which the site's
 * content security policy blocks, so the tokens are rendered here.
 */
export async function highlight(code: string, lang: string): Promise<string> {
	if (!LANGS.includes(lang)) return escape(code);
	highlighter ??= createHighlighter({
		themes: [createCssVariablesTheme({ name: 'site', variablePrefix: '--' })],
		langs: LANGS
	});
	const { tokens } = (await highlighter).codeToTokens(code, { lang: lang as 'sh', theme: 'site' });
	return tokens
		.map((line) =>
			line
				.map((token) => {
					const kind = /^var\(--token-([a-z-]+)\)$/.exec(token.color ?? '')?.[1];
					return kind ? `<span class="t-${kind}">${escape(token.content)}</span>` : escape(token.content);
				})
				.join('')
		)
		.join('\n');
}
