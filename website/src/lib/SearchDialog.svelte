<script lang="ts">
	import { goto } from '$app/navigation';
	import { asset } from '$app/paths';
	import { docPath } from '#lib/paths.ts';
	import { excerpt, search } from '#lib/docs/search.ts';
	import type { SearchEntry } from '#lib/docs/types.ts';

	let dialog: HTMLDialogElement;
	let index = $state.raw<SearchEntry[]>();
	let failed = $state(false);
	let query = $state('');
	let active = $state(0);
	/** Before you type: the first pages of the docs. */
	const first = $derived(index?.filter(({ id }) => !id).slice(0, 7) ?? []);
	const results = $derived(!index ? [] : query.trim() ? search(index, query) : first);
	const href = (entry: SearchEntry) => docPath(entry.slug) + (entry.id ? `#${entry.id}` : '');

	export async function open() {
		if (dialog.open) return;
		query = '';
		active = 0;
		dialog.showModal();
		if (index) return;
		failed = false;
		try {
			const response = await fetch(asset('/search.json' as never));
			if (!response.ok) throw new Error(response.statusText);
			index = await response.json();
		} catch {
			failed = true;
		}
	}

	function onkeydown(event: KeyboardEvent) {
		const typing = (event.target as HTMLElement).closest('input, textarea, select, [contenteditable]');
		if ((event.key === '/' && !typing && !event.metaKey && !event.ctrlKey) || (event.key.toLowerCase() === 'k' && (event.metaKey || event.ctrlKey))) {
			event.preventDefault();
			open();
		}
	}
	// Safari has no closedby. Both the press and the release must be outside, so that
	// selecting text with a drag does not close the search.
	let pressedOutside = false;
	function outside(event: PointerEvent) {
		const r = dialog.getBoundingClientRect();
		return event.clientX < r.left || event.clientX > r.right || event.clientY < r.top || event.clientY > r.bottom;
	}
	const onpointerdown = (event: PointerEvent) => (pressedOutside = outside(event));
	const onpointerup = (event: PointerEvent) => {
		if (!('closedBy' in HTMLDialogElement.prototype) && pressedOutside && outside(event)) dialog.close();
	};
	function onmove(event: KeyboardEvent) {
		if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
			event.preventDefault();
			if (results.length) active = (active + (event.key === 'ArrowDown' ? 1 : results.length - 1)) % results.length;
			document.getElementById(`result-${active}`)?.scrollIntoView({ block: 'nearest' });
		} else if (event.key === 'Escape') {
			// A search field would only clear itself.
			event.preventDefault();
			dialog.close();
		} else if (event.key === 'Enter' && !event.isComposing) {
			event.preventDefault();
			const entry = results[active];
			if (!entry) return;
			dialog.close();
			goto(href(entry) as never);
		}
	}
</script>

<svelte:window {onkeydown} />

<dialog bind:this={dialog} aria-label="Search the docs" closedby="any" {onpointerdown} {onpointerup}>
	<div class="panel">
		<div class="field">
			<!-- svelte-ignore a11y_autofocus -->
			<input
				type="search"
				placeholder="Search the docs"
				aria-label="Search the docs"
				role="combobox"
				aria-expanded={results.length > 0}
				aria-controls="results"
				aria-activedescendant={results.length ? `result-${active}` : undefined}
				autocomplete="off"
				autofocus
				bind:value={query}
				oninput={() => (active = 0)}
				onkeydown={onmove}
			/>
			<button class="button" type="button" onclick={() => dialog.close()}>Close</button>
		</div>
		<p role="status">
			{#if failed}Search couldn’t load. Check your connection, then close this and open it again.
			{:else if query.trim() && index && !results.length}No results for “{query.trim()}”.
			{:else if results.length && query.trim()}{results.length} {results.length === 1 ? 'result' : 'results'}{/if}
		</p>
		<ul id="results" role="listbox" aria-label="Results">
			{#each results as entry, i (entry.slug + '#' + entry.id)}
				<li id="result-{i}" role="option" aria-selected={i === active}>
					<a href={href(entry)} tabindex="-1" onclick={() => dialog.close()} onpointermove={() => (active = i)}>
						<b>{entry.heading}</b>{#if entry.heading !== entry.title}<span>{entry.title}</span>{/if}
						<small>{excerpt(entry.text, query)}</small>
					</a>
				</li>
			{/each}
		</ul>
	</div>
</dialog>

<style>
	dialog {
		width: min(640px, calc(100vw - 24px));
		max-height: min(620px, calc(100dvh - 48px));
		margin: 12vh auto auto;
		padding: 0;
		border: 1px solid var(--control);
		border-radius: 12px;
		background: var(--bg);
		color: var(--ink);
		overscroll-behavior: contain;
	}
	dialog::backdrop {
		background: rgb(13 15 17 / 0.45);
		overflow: hidden;
		overscroll-behavior: contain;
	}
	.panel {
		padding: 14px;
	}
	.field {
		position: sticky;
		top: 0;
		z-index: 1;
		display: flex;
		gap: 10px;
		margin: -14px -14px 0;
		padding: 14px 14px 10px;
		background: var(--bg);
	}
	input {
		flex: 1;
		min-width: 0;
		padding: 8px 12px;
		border: 1px solid var(--control);
		border-radius: 8px;
		background: transparent;
		appearance: none;
	}
	input:focus-visible {
		outline-offset: -2px;
	}
	input::-webkit-search-cancel-button {
		appearance: none;
	}
	input::placeholder {
		color: var(--sub);
		opacity: 1;
	}
	p {
		color: var(--sub);
		font-size: 14px;
		margin: 0 2px 4px;
		min-height: 1.5em;
	}
	ul {
		margin: 0;
		padding: 0;
		list-style: none;
	}
	li {
		scroll-margin-top: 80px;
	}
	li a {
		display: block;
		padding: 9px 12px;
		border-radius: 8px;
		text-decoration: none;
	}
	li[aria-selected='true'] a {
		background: var(--code);
		outline: 1px solid var(--ink);
		outline-offset: -1px;
	}
	span {
		color: var(--sub);
		margin-left: 10px;
	}
	small {
		display: block;
		color: var(--sub);
		font-size: 14px;
		overflow-wrap: anywhere;
	}
	@media (max-width: 600px) {
		dialog {
			margin-top: 12px;
		}
	}
</style>
