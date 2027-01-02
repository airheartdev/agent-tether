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
		<button class="button menu" type="button" popovertarget="menu">Menu</button>
		<button class={['button', !live && 'hide']} type="button" aria-keyshortcuts="/ Meta+K Control+K" onclick={() => search.open()}>Search</button>
		<a class="github" href="https://github.com/airheartdev/agent-tether">GitHub</a>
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
	header {
		border-bottom: 1px solid var(--rule);
	}
	.bar,
	.columns {
		max-width: 1376px;
		margin: 0 auto;
		padding: 0 32px;
	}
	.bar {
		display: flex;
		align-items: center;
		gap: 20px;
		height: 64px;
	}
	.name {
		margin-right: auto;
		font-size: 18px;
		font-weight: 650;
		text-decoration: none;
	}
	.menu {
		display: none;
	}
	/* Search needs JavaScript. Its place stays, so that nothing moves. */
	.hide {
		visibility: hidden;
	}
	.columns {
		display: grid;
		grid-template-columns: 210px minmax(0, 1fr);
		gap: 56px;
		padding-top: 36px;
	}
	.side {
		position: sticky;
		top: 24px;
		align-self: start;
		max-height: calc(100dvh - 48px);
		overflow-y: auto;
		padding: 2px 4px 24px;
	}
	#menu {
		width: min(320px, calc(100vw - 36px));
		max-height: calc(100dvh - 90px);
		inset: 64px 18px auto auto;
		margin: 0;
		padding: 18px;
		border: 1px solid var(--ink);
		background: var(--bg);
		color: var(--ink);
		overflow-y: auto;
	}
	@media (max-width: 900px) {
		.bar {
			padding: 0 18px;
			gap: 10px;
		}
		.columns {
			grid-template-columns: minmax(0, 1fr);
			padding: 26px 18px 0;
		}
		.side {
			display: none;
		}
		.menu {
			display: inline-block;
		}
	}
	@media (max-width: 420px) {
		.github {
			display: none;
		}
	}
	@media (max-width: 360px) {
		.bar .button {
			padding: 8px 12px;
		}
	}
</style>
