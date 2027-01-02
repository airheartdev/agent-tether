import { expect, test } from 'vitest';
import { excerpt, search } from './search.ts';

const entry = (slug: string, heading: string, text: string, id = heading) => ({ slug, id, title: slug, heading, text });
const index = [entry('a', 'Other', 'install gVisor here'), entry('b', 'gVisor', 'the runtime'), entry('c', 'Nothing', 'no match')];

test('a heading match comes before a text match', () => {
	expect(search(index, 'gvisor').map(({ slug }) => slug)).toEqual(['b', 'a']);
});
test('every word must match, from its start', () => {
	expect(search(index, 'gvisor install').map(({ slug }) => slug)).toEqual(['a']);
	expect(search(index, 'visor')).toEqual([]);
	expect(search(index, '  ')).toEqual([]);
});
test('the excerpt shows the match', () => {
	expect(excerpt(`${'word '.repeat(60)}needle end`, 'needle')).toContain('needle');
});
