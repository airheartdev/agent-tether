<script lang="ts">
	import { docPath } from '#lib/paths.ts';
	import still from '#lib/landing/still.webp';
	let { data } = $props();
	const quickstart = docPath('quickstart');
	const steps = [
		['build-the-image', 'Build the image'],
		['start-the-stand-in-model', 'Start a stand-in model'],
		['run-one-attempt', 'Run one attempt']
	];
</script>

<svelte:head>
	<title>Docs | AgentTether</title>
	<meta name="description" content="Set up AgentTether, connect a model and tools, and run it." />
</svelte:head>

<main id="main">
	<h1>Docs</h1>
	<section class="start" aria-labelledby="start">
		<div>
			<h2 id="start">Run your first attempt</h2>
			<p>You need Docker and Go, but no API key.</p>
			<ol>
				{#each steps as [id, name] (id)}<li><a href="{quickstart}#{id}">{name}</a></li>{/each}
			</ol>
			<a class="button primary" href={quickstart}>Open the quickstart</a>
		</div>
		<img src={still} alt="" width="1240" height="920" />
	</section>
	{#each data.groups as group (group.title)}
		<section class="group" aria-labelledby="group-{group.title}">
			<h2 id="group-{group.title}">{group.title}</h2>
			<ul>
				{#each group.docs as doc (doc.slug)}
					<li><a href={docPath(doc.slug)}><b>{doc.title}</b><span>{doc.about}</span></a></li>
				{/each}
			</ul>
		</section>
	{/each}
	<p class="release">{data.release} is a prerelease. Not for production use yet.</p>
</main>

<style>
	main {
		max-width: 920px;
		padding: 36px 0 72px;
	}
	h1 {
		font-size: 36px;
		margin-bottom: 20px;
	}
	.start {
		display: grid;
		grid-template-columns: minmax(0, 1fr) minmax(0, 300px);
		align-items: center;
		gap: 24px;
		padding: 28px 28px 28px 32px;
		border-radius: 12px;
		background: var(--stage);
	}
	.start h2 {
		font-size: 24px;
		margin-bottom: 6px;
	}
	.start p {
		color: var(--sub);
	}
	.start ol {
		margin: 16px 0 20px;
		padding-left: 1.3em;
	}
	.start li {
		padding: 3px 0;
	}
	.start li::marker {
		color: var(--sub);
		font-variant-numeric: tabular-nums;
	}
	img {
		width: 100%;
		height: auto;
	}
	.group {
		display: grid;
		grid-template-columns: 84px minmax(0, 1fr);
		gap: 16px;
		margin-top: 36px;
	}
	.group h2 {
		padding-top: 13px;
		font-size: 17px;
	}
	.group ul {
		margin: 0;
		padding: 0;
		border-top: 1px solid var(--rule);
		list-style: none;
	}
	.group li {
		border-bottom: 1px solid var(--rule);
	}
	.group a {
		display: grid;
		grid-template-columns: minmax(0, 190px) minmax(0, 1fr);
		align-items: baseline;
		gap: 16px;
		padding: 12px 10px;
		text-decoration: none;
	}
	b {
		font-weight: 600;
	}
	span,
	.release {
		color: var(--sub);
	}
	.group span {
		font-size: 15px;
		text-wrap: pretty;
	}
	.release {
		margin-top: 36px;
		font-size: 15px;
	}
	@media (hover: hover) and (pointer: fine) {
		.group a:hover {
			background: var(--code);
		}
		.group a:hover b {
			text-decoration: underline;
			text-decoration-thickness: 1px;
			text-underline-offset: 4px;
		}
	}
	@media (max-width: 900px) {
		main {
			padding-top: 26px;
		}
	}
	@media (max-width: 680px) {
		.start {
			grid-template-columns: minmax(0, 1fr);
			padding: 22px;
		}
		img {
			display: none;
		}
		.group {
			grid-template-columns: minmax(0, 1fr);
			gap: 8px;
		}
		.group a {
			grid-template-columns: minmax(0, 1fr);
			gap: 2px;
			padding-inline: 0;
		}
	}
</style>
