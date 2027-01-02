import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { expect, test } from 'vitest';
import { createDocs } from './docs.ts';
import { manifest } from './manifest.ts';

const clone = '```sh\ngit clone --branch v1.0.0 https://example.com/x\n```\n';

function repo(files: Record<string, string>) {
	const root = mkdtempSync(join(tmpdir(), 'docs-'));
	const all = { 'README.md': clone, 'docs/quickstart.md': `# Quickstart\n\n${clone}`, ...files };
	for (const [name, text] of Object.entries(all)) {
		mkdirSync(dirname(join(root, name)), { recursive: true });
		writeFileSync(join(root, name), text);
	}
	return root;
}
const pages = (...names: string[]) => [
	{ title: 'All', docs: ['quickstart', ...names].map((slug) => ({ slug, title: slug, file: `docs/${slug}.md` })) }
];
const html = async (body: string, files: Record<string, string> = {}) =>
	(await createDocs(repo({ 'docs/a.md': body, ...files }), '/base', pages('a')).loadDoc('a')).html;

test('a link to a page goes to the site, with its anchor', async () => {
	expect(await html('[q](quickstart.md#quickstart)')).toContain('href="/base/docs/quickstart/#quickstart"');
	expect(await html('# Top\n\n[t](#top)')).toContain('href="#top"');
});
test('a link to another file goes to GitHub', async () => {
	expect(await html('[x](../x.go)', { 'x.go': '' })).toContain('agent-tether/blob/main/x.go"');
	expect(await html('[d](../dir)', { 'dir/x.go': '' })).toContain('agent-tether/tree/main/dir"');
});
test('a broken link fails', async () => {
	await expect(html('[x](gone.md)')).rejects.toThrow('points to nothing');
	await expect(html('[x](quickstart.md#gone)')).rejects.toThrow('no such heading');
	await expect(html('[x](../../etc)')).rejects.toThrow('points to nothing');
});
test('an unsafe link fails', async () => {
	for (const href of ['javascript:alert(1)', 'JavaScript:alert(1)', 'data:text/html,x', '//evil.example', 'http://x.example']) {
		await expect(html(`[x](${href})`)).rejects.toThrow('not allowed');
	}
});
test('raw HTML is shown as text', async () => {
	const out = await html('a <b>c</b>\n\n<script>alert(1)</script>\n\n```html\n<script>\n```\n\n| <i>x</i> |\n|---|\n| <img src=x> |');
	expect(out).not.toMatch(/<(script|b|i|img)[ >]/);
	expect(out).toContain('&#60;script&#62;');
});
test('code is colored with classes, never with style attributes', async () => {
	const out = await html('```sh\necho "a" # b\n```');
	expect(out).toContain('class="t-');
	expect(out).not.toContain('style=');
});
test('two equal headings get different ids, as on GitHub', async () => {
	const doc = await createDocs(repo({ 'docs/a.md': '# T\n\n## Run `x` (C1)\n\n## Run `x` (C1)' }), '', pages('a')).loadDoc('a');
	expect(doc.toc.map(({ id }) => id)).toEqual(['run-x-c1', 'run-x-c1-1']);
});
test('a page missing from the manifest fails', () => {
	expect(() => createDocs(repo({ 'docs/b.md': '# B' }), '', pages())).toThrow('docs/b.md is not in');
});
test('two different release tags fail', () => {
	const docs = createDocs(repo({ 'README.md': clone.replace('v1.0.0', 'v2.0.0') }), '', pages());
	expect(() => docs.release()).toThrow('different releases');
});
test('search entries point at their section', () => {
	const docs = createDocs(repo({ 'docs/a.md': '# A\n\nintro\n\n## Two\n\n- one `code`\n\n| h |\n|---|\n| cell |' }), '', pages('a'));
	expect(docs.searchIndex().filter(({ slug }) => slug === 'a')).toEqual([
		{ slug: 'a', id: '', title: 'a', heading: 'a', text: 'intro' },
		{ slug: 'a', id: 'two', title: 'a', heading: 'Two', text: 'one code h cell' }
	]);
});
test("this repository's pages all render", async () => {
	const docs = createDocs(resolve('..'), '/agent-tether');
	expect(docs.release()).toMatch(/^v\d/);
	expect(docs.buildCommands()).toContain('make image PROFILE=claude');
	for (const { slug } of manifest.flatMap((group) => group.docs)) {
		expect((await docs.loadDoc(slug)).html, slug).toContain('<h1');
	}
});
