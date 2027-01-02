import type { SearchEntry } from './types.ts';

/** Sections that hold every word of the query, the best first. Words match from their start. */
export function search(index: SearchEntry[], query: string, limit = 12): SearchEntry[] {
	const words = query.toLowerCase().split(/\s+/).filter(Boolean);
	if (!words.length) return [];
	const has = (text: string, word: string) => {
		for (let at = text.indexOf(word); at !== -1; at = text.indexOf(word, at + 1)) {
			if (at === 0 || !/[a-z0-9]/.test(text[at - 1]!)) return true;
		}
		return false;
	};
	return index
		.map((entry, order) => {
			const title = entry.title.toLowerCase();
			const heading = entry.heading.toLowerCase();
			const text = entry.text.toLowerCase();
			let score = 0;
			for (const word of words) {
				const points = (has(heading, word) ? 8 : 0) + (has(title, word) ? 5 : 0) + (has(text, word) ? 1 : 0);
				if (!points) return { entry, order, score: 0 };
				score += points;
			}
			return { entry, order, score };
		})
		.filter(({ score }) => score > 0)
		.sort((a, b) => b.score - a.score || a.order - b.order)
		.slice(0, limit)
		.map(({ entry }) => entry);
}

/** The part of a section's text around the first matching word. */
export function excerpt(text: string, query: string, length = 140): string {
	const word = query.toLowerCase().split(/\s+/).find((w) => w && text.toLowerCase().includes(w));
	const at = word ? text.toLowerCase().indexOf(word) : 0;
	const start = at < 50 ? 0 : text.lastIndexOf(' ', at - 40) + 1;
	const part = text.slice(start, start + length);
	return `${start ? '…' : ''}${part}${start + length < text.length ? '…' : ''}`;
}
