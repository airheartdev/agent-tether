<script lang="ts">
	import { page } from '$app/state';
	import { docPath } from '#lib/paths.ts';
	import type { DocGroup } from '#lib/docs/types.ts';
	let { groups, label, onpick }: { groups: DocGroup[]; label: string; onpick?: () => void } = $props();
	/** The groups most people need. The others open when you are in them. */
	const main = ['Start', 'Build', 'Run'];
	const open = (group: DocGroup) => main.includes(group.title) || group.docs.some(({ slug }) => slug === page.params.slug);
</script>

<nav aria-label={label}>
	<a class="all" href={docPath()} aria-current={page.params.slug ? undefined : 'page'} onclick={onpick}>All docs</a>
	{#each groups as group (group.title)}
		<details open={open(group)}>
			<summary>{group.title}<svg viewBox="0 0 12 12" aria-hidden="true"><path d="m4 2 4 4-4 4" /></svg></summary>
			<ul>
				{#each group.docs as doc (doc.slug)}
					<li>
						<a href={docPath(doc.slug)} aria-current={page.params.slug === doc.slug ? 'page' : undefined} onclick={onpick}>{doc.title}</a>
					</li>
				{/each}
			</ul>
		</details>
	{/each}
</nav>

<style>
	nav {
		font-size: 14.5px;
		line-height: 1.4;
	}
	details {
		margin-top: 14px;
	}
	summary {
		display: flex;
		align-items: center;
		justify-content: space-between;
		padding: 6px 10px;
		border-radius: 6px;
		font-weight: 600;
		list-style: none;
		cursor: pointer;
	}
	summary::-webkit-details-marker {
		display: none;
	}
	svg {
		width: 12px;
		height: 12px;
		fill: none;
		stroke: var(--sub);
		stroke-width: 1.5;
	}
	details[open] svg {
		transform: rotate(90deg);
	}
	ul {
		margin: 2px 0 0;
		padding: 0;
		list-style: none;
	}
	a {
		display: block;
		padding: 6px 10px;
		border-radius: 6px;
		color: var(--sub);
		text-decoration: none;
	}
	a[aria-current] {
		background: var(--stage);
		color: var(--ink);
		font-weight: 550;
	}
	:focus-visible {
		outline-offset: -2px;
	}
	@media (hover: hover) and (pointer: fine) {
		a:hover,
		summary:hover {
			color: var(--ink);
			background: var(--code);
		}
		a[aria-current]:hover {
			background: var(--stage);
		}
	}
	@media (pointer: coarse) {
		a,
		summary {
			padding-block: 10px;
		}
	}
</style>
