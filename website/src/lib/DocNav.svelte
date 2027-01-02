<script lang="ts">
	import { page } from '$app/state';
	import { docPath } from '#lib/paths.ts';
	import type { DocGroup } from '#lib/docs/types.ts';
	let { groups, label, onpick }: { groups: DocGroup[]; label: string; onpick?: () => void } = $props();
</script>

<nav aria-label={label}>
	{#each groups as group (group.title)}
		<p>{group.title}</p>
		<ul>
			{#each group.docs as doc (doc.slug)}
				<li>
					<a
						href={docPath(doc.slug)}
						aria-current={page.params.slug === doc.slug ? 'page' : undefined}
						onclick={onpick}>{doc.title}</a
					>
				</li>
			{/each}
		</ul>
	{/each}
</nav>

<style>
	p {
		font-weight: 600;
		margin: 22px 0 4px;
	}
	p:first-child {
		margin-top: 0;
	}
	ul {
		margin: 0;
		padding: 0;
		list-style: none;
	}
	a {
		display: block;
		padding: 5px 0;
		color: var(--sub);
		text-decoration: none;
	}
	a[aria-current] {
		color: var(--ink);
		text-decoration: underline;
		text-decoration-thickness: 2px;
	}
	@media (hover: hover) and (pointer: fine) {
		a:hover {
			color: var(--ink);
			text-decoration: underline;
		}
	}
</style>
