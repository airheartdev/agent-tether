<script lang="ts">
	import { onMount } from 'svelte';
	import { resolve } from '$app/paths';
	import DocNav from '#lib/DocNav.svelte';
	import SearchDialog from '#lib/SearchDialog.svelte';
	let { data, children } = $props();
	let search: SearchDialog;
	let menu: HTMLElement;
	let live = $state(false);
	onMount(() => (live = true));
</script>

<header>
	<div class="bar">
		<a class="name" href={resolve('/')}>AgentTether</a>
		<!-- Search needs JavaScript. Its place stays, so that nothing moves. -->
		<button class={['search', !live && 'hide']} type="button" aria-keyshortcuts="/ Meta+K Control+K" onclick={() => search.open()}>
			<svg viewBox="0 0 16 16" aria-hidden="true"><circle cx="7" cy="7" r="4.5" /><path d="m10.500 10.500 3.500 3.500" /></svg>
			<span>Search{" "}<span class="wide">the docs</span></span>
			<kbd aria-hidden="true">/</kbd>
		</button>
		<a class="github" href="https://github.com/airheartdev/agent-tether">GitHub</a>
		<button class="button menu" type="button" popovertarget="menu">Menu</button>
	</div>
</header>
<div id="menu" popover bind:this={menu}>
	<DocNav groups={data.groups} label="Docs menu" onpick={() => menu.hidePopover()} />
</div>
<div class="columns">
	<div class="side"><DocNav groups={data.groups} label="Docs" /></div>
	{@render children()}
</div>
<SearchDialog bind:this={search} />

<style>
	:global(html) {
		scroll-padding-top: calc(var(--bar) + 24px);
	}
	header {
		position: sticky;
		top: 0;
		z-index: 5;
		background: var(--bg);
		border-bottom: 1px solid var(--rule);
	}
	.bar,
	.columns {
		max-width: 1376px;
		margin: 0 auto;
		padding: 0 32px;
	}
	.bar {
		display: grid;
		grid-template-columns: 216px minmax(0, 420px) 1fr;
		align-items: center;
		gap: 44px;
		height: var(--bar);
	}
	.name {
		padding-left: 10px;
		font-size: 18px;
		font-weight: 650;
		text-decoration: none;
	}
	.search {
		display: flex;
		align-items: center;
		gap: 10px;
		height: 38px;
		padding: 0 8px 0 12px;
		border: 1px solid var(--control);
		border-radius: 8px;
		background: transparent;
		color: var(--sub);
		font-size: 15px;
		text-align: left;
		cursor: pointer;
	}
	.search svg {
		width: 16px;
		height: 16px;
		fill: none;
		stroke: currentColor;
		stroke-width: 1.5;
	}
	kbd {
		margin-left: auto;
		min-width: 22px;
		border: 1px solid var(--rule);
		border-radius: 5px;
		font: 13px/20px var(--mono);
		text-align: center;
	}
	.github {
		justify-self: end;
	}
	.menu {
		display: none;
	}
	.hide {
		visibility: hidden;
	}
	.columns {
		display: grid;
		grid-template-columns: 216px minmax(0, 1fr);
		gap: 44px;
	}
	.side {
		position: sticky;
		top: var(--bar);
		align-self: start;
		max-height: calc(100dvh - var(--bar));
		overflow-y: auto;
		overscroll-behavior: contain;
		padding: 28px 0 32px;
		scrollbar-width: thin;
	}
	#menu {
		width: min(340px, calc(100vw - 36px));
		max-height: calc(100dvh - var(--bar) - 24px);
		inset: calc(var(--bar) + 8px) 18px auto auto;
		margin: 0;
		padding: 12px;
		border: 1px solid var(--control);
		border-radius: 10px;
		background: var(--bg);
		color: var(--ink);
		overflow-y: auto;
		overscroll-behavior: contain;
	}
	@media (hover: hover) and (pointer: fine) {
		.search:hover {
			border-color: var(--ink);
			color: var(--ink);
		}
	}
	@media (max-width: 900px) {
		.bar {
			display: flex;
			gap: 10px;
			padding: 0 18px;
		}
		.name {
			margin-right: auto;
			padding: 0;
		}
		.search {
			height: 40px;
			padding: 0 14px 0 12px;
		}
		.wide,
		kbd {
			display: none;
		}
		.columns {
			grid-template-columns: minmax(0, 1fr);
			padding: 0 18px;
		}
		.side {
			display: none;
		}
		.menu {
			display: inline-block;
		}
	}
	@media (max-width: 480px) {
		.github {
			display: none;
		}
	}
	@media (max-width: 360px) {
		.search svg {
			display: none;
		}
	}
</style>
