<script lang="ts">
	import { docPath } from '#lib/paths.ts';
	let { data } = $props();
</script>

<svelte:head>
	<title>Docs | AgentTether</title>
	<meta name="description" content="Set up AgentTether, connect a model and tools, and run it." />
</svelte:head>

<main id="main">
	<h1>Docs</h1>
	<p>New here? Start with the <a href={docPath('quickstart')}>quickstart</a>. It needs no API key.</p>
	<p class="release">Latest release: {data.release}, a prerelease. Not for production use yet.</p>
	{#each data.groups as group (group.title)}
		<h2>{group.title}</h2>
		<ul>
			{#each group.docs as doc (doc.slug)}
				<li><a href={docPath(doc.slug)}>{doc.title}</a></li>
			{/each}
		</ul>
	{/each}
</main>

<style>
	main {
		padding-bottom: 80px;
	}
	h1 {
		font-size: 36px;
		margin-bottom: 14px;
	}
	h2 {
		font-size: 19px;
		margin: 32px 0 8px;
	}
	.release {
		color: var(--sub);
		margin-top: 6px;
	}
	ul {
		margin: 0;
		padding: 0;
		list-style: none;
	}
	li {
		padding: 5px 0;
	}
</style>
