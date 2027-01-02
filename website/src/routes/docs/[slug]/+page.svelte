<script lang="ts">
	import { copyButtons } from '#lib/copy.ts';
	import { docPath } from '#lib/paths.ts';
	let { data } = $props();
	const doc = $derived(data.doc);
	let article: HTMLElement;
	let here = $state('');

	$effect(() => {
		void doc.html;
		return copyButtons(article);
	});
	// Marks the section being read: the last one whose heading has passed the top.
	$effect(() => {
		const headings = doc.toc.map(({ id }) => document.getElementById(id)).filter((h) => h !== null);
		const mark = () => {
			const passed = headings.filter((h) => h.getBoundingClientRect().top < 140);
			here = passed.at(-1)?.id ?? '';
		};
		const watch = new IntersectionObserver(mark, { rootMargin: '-139px 0px 0px' });
		for (const heading of headings) watch.observe(heading);
		mark();
		return () => watch.disconnect();
	});
</script>

<svelte:head>
	<title>{doc.title} | AgentTether</title>
	<meta name="description" content={doc.description} />
</svelte:head>

{#snippet contents()}
	<ul>
		{#each doc.toc as heading (heading.id)}
			<li class={{ deep: heading.depth === 3 }}>
				<a href="#{heading.id}" aria-current={here === heading.id ? 'location' : undefined}>{heading.text}</a>
			</li>
		{/each}
	</ul>
{/snippet}

<div class="page">
	<main id="main">
		<!-- The renderer escapes raw HTML and refuses unsafe links: src/lib/docs/docs.ts. -->
		<!-- eslint-disable svelte/no-at-html-tags -->
		<article bind:this={article}>
			<div class="intro">{@html doc.intro}</div>
			{#if doc.toc.length > 1}
				{#key doc.slug}
					<details class="inline">
						<summary>On this page</summary>
						{@render contents()}
					</details>
				{/key}
			{/if}
			{@html doc.html}
		</article>
		<footer>
			<nav aria-label="Previous and next page">
				{#if doc.prev}<a href={docPath(doc.prev.slug)}><small>Previous</small>{doc.prev.title}</a>{/if}
				{#if doc.next}<a class="next" href={docPath(doc.next.slug)}><small>Next</small>{doc.next.title}</a>{/if}
			</nav>
			<p><a href={doc.source}>View this page on GitHub</a></p>
		</footer>
	</main>
	{#if doc.toc.length > 1}
		<nav class="toc" aria-label="On this page">
			<p>On this page</p>
			{@render contents()}
		</nav>
	{/if}
</div>

<style>
	.page {
		display: grid;
		grid-template-columns: minmax(0, 720px) minmax(0, 210px);
		gap: 56px;
		justify-content: space-between;
	}
	main {
		padding-top: 36px;
	}
	.toc {
		position: sticky;
		top: var(--bar);
		align-self: start;
		max-height: calc(100dvh - var(--bar));
		overflow-y: auto;
		overscroll-behavior: contain;
		padding: 40px 4px 32px;
		font-size: 14px;
		scrollbar-width: thin;
	}
	.toc p {
		margin-bottom: 6px;
		font-weight: 600;
	}
	:is(.toc, .inline) {
		& ul {
			margin: 0;
			padding: 0;
			list-style: none;
		}
		& li {
			margin: 0;
			padding: 4px 0;
			line-height: 1.35;
		}
		& .deep {
			padding-left: 14px;
		}
		& li a {
			color: var(--sub);
			text-decoration: none;
			overflow-wrap: anywhere;
		}
	}
	.toc a[aria-current] {
		color: var(--ink);
		font-weight: 550;
	}
	@media (hover: hover) and (pointer: fine) {
		:is(.toc, .inline) li a:hover {
			color: var(--ink);
			text-decoration: underline;
		}
	}
	.inline {
		display: none;
		margin: 24px 0 0;
		border: 1px solid var(--rule);
		border-radius: 8px;
		font-size: 15px;
	}
	.inline summary {
		padding: 10px 16px;
		font-weight: 600;
		cursor: pointer;
	}
	.inline ul {
		padding: 0 16px 12px;
	}
	article :global {
		overflow-wrap: break-word;

		h1 {
			margin-bottom: 14px;
			font-size: 36px;
		}
		.intro > h1 + p {
			color: var(--sub);
			font-size: 19px;
			line-height: 1.5;
		}
		h2 {
			margin: 48px 0 14px;
			padding-top: 28px;
			border-top: 1px solid var(--rule);
			font-size: 25px;
		}
		h3 {
			margin: 34px 0 10px;
			font-size: 18.5px;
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
			margin: 7px 0;
		}
		li::marker {
			color: var(--sub);
		}
		:not(pre) > code {
			padding: 0.12em 0.35em;
			border-radius: 4px;
			background: var(--code);
			overflow-wrap: anywhere;
		}
		blockquote {
			margin: 18px 0;
			padding: 2px 18px;
			border: 1px solid var(--rule);
			border-radius: 8px;
		}
		.alert {
			margin: 20px 0;
			padding: 14px 18px;
			border: 1px solid var(--control);
			border-radius: 8px;
		}
		.alert.warning {
			border-color: var(--ink);
		}
		.alert p {
			margin: 0;
		}
		.alert p + p {
			margin-top: 4px;
		}
		.alert .label {
			font-weight: 650;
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
			margin: 20px 0;
			border: 1px solid var(--rule);
			border-radius: 8px;
			overflow-x: auto;
		}
		table {
			min-width: 100%;
			border-collapse: collapse;
			font-size: 15px;
			line-height: 1.45;
		}
		th,
		td {
			min-width: 8em;
			padding: 10px 16px;
			border-bottom: 1px solid var(--rule);
			text-align: left;
			vertical-align: top;
		}
		th {
			background: var(--code);
			font-weight: 600;
		}
		tr:last-child td {
			border-bottom: 0;
		}
		td:first-child code {
			white-space: nowrap;
			overflow-wrap: normal;
		}
	}
	footer {
		margin: 64px 0 72px;
	}
	footer nav {
		display: grid;
		grid-template-columns: 1fr 1fr;
		gap: 16px;
	}
	footer nav a {
		padding: 12px 16px;
		border: 1px solid var(--rule);
		border-radius: 8px;
		font-weight: 600;
		text-decoration: none;
	}
	footer small {
		display: block;
		color: var(--sub);
		font-size: 14px;
		font-weight: 400;
	}
	footer .next {
		grid-column: 2;
		text-align: right;
	}
	footer p {
		margin-top: 20px;
		font-size: 15px;
	}
	footer p a {
		color: var(--sub);
	}
	@media (hover: hover) and (pointer: fine) {
		footer nav a:hover {
			border-color: var(--ink);
		}
	}
	@media (max-width: 1240px) {
		.page {
			grid-template-columns: minmax(0, 720px);
		}
		.toc {
			display: none;
		}
		.inline {
			display: block;
		}
	}
	@media (max-width: 900px) {
		main {
			padding-top: 26px;
		}
		article :global h1 {
			font-size: 30px;
		}
		article :global .intro > h1 + p {
			font-size: 18px;
		}
	}
</style>
