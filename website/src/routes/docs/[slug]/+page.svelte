<script lang="ts">
	import { copyFrom } from '#lib/copy.ts';
	import { docPath } from '#lib/paths.ts';
	let { data } = $props();
	const doc = $derived(data.doc);
	let article: HTMLElement;

	// The Markdown is rendered at build time. The copy buttons appear once they can work.
	$effect(() => {
		void doc.html;
		for (const button of article.querySelectorAll<HTMLButtonElement>('.copy')) button.hidden = false;
		const copy = (event: Event) => {
			const button = (event.target as Element).closest<HTMLButtonElement>('.copy');
			if (button) copyFrom(button, button.parentElement?.querySelector('pre')?.textContent ?? '');
		};
		article.addEventListener('click', copy);
		return () => article.removeEventListener('click', copy);
	});
</script>

<svelte:head>
	<title>{doc.title} | AgentTether</title>
	<meta name="description" content={doc.description} />
</svelte:head>

<div class="page">
	<main id="main">
		<article bind:this={article}>
			<!-- The renderer escapes raw HTML and refuses unsafe links: src/lib/docs/docs.ts. -->
			<!-- eslint-disable-next-line svelte/no-at-html-tags -->
			{@html doc.html}
		</article>
		<footer>
			<nav aria-label="Previous and next page">
				{#if doc.prev}<a href={docPath(doc.prev.slug)}>Previous: {doc.prev.title}</a>{/if}
				{#if doc.next}<a class="next" href={docPath(doc.next.slug)}>Next: {doc.next.title}</a>{/if}
			</nav>
			<p><a href={doc.source}>View this page on GitHub</a></p>
		</footer>
	</main>
	{#if doc.toc.length > 1}
		<nav class="toc" aria-label="On this page">
			<p>On this page</p>
			<ul>
				{#each doc.toc as heading (heading.id)}
					<li class={{ deep: heading.depth === 3 }}><a href="#{heading.id}">{heading.text}</a></li>
				{/each}
			</ul>
		</nav>
	{/if}
</div>

<style>
	.page {
		display: grid;
		grid-template-columns: minmax(0, 74ch) minmax(0, 220px);
		gap: 56px;
		justify-content: space-between;
	}
	.toc {
		position: sticky;
		top: 24px;
		align-self: start;
		max-height: calc(100dvh - 48px);
		overflow-y: auto;
		font-size: 14px;
		padding: 2px 4px 24px;
	}
	.toc p {
		font-weight: 600;
		margin-bottom: 6px;
	}
	.toc ul {
		margin: 0;
		padding: 0;
		list-style: none;
	}
	.toc li {
		padding: 4px 0;
		line-height: 1.35;
	}
	.toc .deep {
		padding-left: 12px;
	}
	.toc a {
		color: var(--sub);
		text-decoration: none;
		overflow-wrap: anywhere;
	}
	@media (hover: hover) and (pointer: fine) {
		.toc a:hover {
			color: var(--ink);
			text-decoration: underline;
		}
	}
	article :global {
		overflow-wrap: break-word;

		h1 {
			font-size: 36px;
			margin-bottom: 18px;
		}
		h2 {
			font-size: 24px;
			margin: 44px 0 12px;
		}
		h3 {
			font-size: 19px;
			margin: 32px 0 10px;
		}
		h4 {
			margin: 24px 0 8px;
		}
		p {
			margin: 14px 0;
		}
		ul,
		ol {
			margin: 14px 0;
			padding-left: 1.4em;
		}
		li {
			margin: 8px 0;
		}
		li::marker {
			color: var(--sub);
		}
		:not(pre) > code {
			padding: 0.1em 0.3em;
			background: var(--code);
			overflow-wrap: anywhere;
		}
		blockquote {
			margin: 18px 0;
			padding: 2px 18px;
			border: 1px solid var(--rule);
		}
		.anchor {
			color: var(--sub);
			text-decoration: none;
			opacity: 0;
		}
		:is(h2, h3, h4):hover .anchor,
		.anchor:focus-visible {
			opacity: 1;
		}
		.table {
			margin: 18px 0;
			overflow-x: auto;
		}
		table {
			border-collapse: collapse;
			font-size: 14.5px;
			min-width: 100%;
		}
		th,
		td {
			min-width: 9em;
			padding: 9px 16px 9px 0;
			border-bottom: 1px solid var(--rule);
			text-align: left;
			vertical-align: top;
		}
	}
	footer {
		margin: 56px 0 72px;
		padding-top: 18px;
		border-top: 1px solid var(--rule);
	}
	footer nav {
		display: flex;
		flex-wrap: wrap;
		gap: 10px 24px;
	}
	footer .next {
		margin-left: auto;
	}
	footer p {
		margin-top: 18px;
	}
	footer p a {
		color: var(--sub);
	}
	@media (max-width: 1180px) {
		.page {
			grid-template-columns: minmax(0, 74ch);
		}
		.toc {
			display: none;
		}
	}
	@media (max-width: 900px) {
		article :global h1 {
			font-size: 30px;
		}
	}
</style>
