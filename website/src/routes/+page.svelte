<script lang="ts">
	import { onMount } from 'svelte';
	import { asset } from '$app/paths';
	import { copyButtons } from '#lib/copy.ts';
	import { docPath } from '#lib/paths.ts';
	import LiveRun from '#lib/landing/LiveRun.svelte';
	let { data } = $props();
	let main: HTMLElement;
	onMount(() => copyButtons(main));

	const title = 'AgentTether: tether any AI agent to your app';
	const description =
		'Tether any AI agent to your app, secured in a sandbox. Control how it works for your application.';
	const limits = [
		['Your files', 'Any your account can open', 'None'],
		['System files', 'Any your account can change', 'The container’s own, read-only'],
		['Memory and CPU', 'All of it', '1 GB and 1 CPU by default'],
		['Your API key', 'The agent holds it', 'Your code holds it'],
		['After the run', 'Changes stay', 'The container is deleted']
	];
	const site = 'https://airheartdev.github.io';
</script>

<svelte:head>
	<title>{title}</title>
	<meta name="description" content={description} />
	<meta property="og:title" content={title} />
	<meta property="og:description" content={description} />
	<meta property="og:type" content="website" />
	<meta property="og:url" content="{site}/agent-tether/" />
	<meta property="og:image" content="{site}/agent-tether/social.jpg" />
	<meta name="twitter:card" content="summary_large_image" />
	<link rel="canonical" href="{site}/agent-tether/" />
</svelte:head>

<header class="wrap">
	<b>AgentTether</b>
	<nav aria-label="Site">
		<a href={docPath()}>Docs</a>
		<a href="https://github.com/airheartdev/agent-tether">GitHub</a>
		<a class="button" href={docPath('quickstart')}>Try it locally</a>
	</nav>
</header>

<main id="main" bind:this={main}>
	<div class="wrap grid hero">
		<h1 class="wide">Tether any AI agent to your app, secured in a sandbox.</h1>
		<div>
			<p class="how">Control how it works for your application.</p>
			<p class="go"><a class="button primary flow" href={docPath('quickstart')}>Try it locally</a> No API key needed</p>
			<p class="small">Prerelease {data.release}</p>
		</div>
	</div>

	<LiveRun />

	<section class="wrap grid pair code-sample" aria-labelledby="app">
		<div>
			<h2 id="app">Add it to your app</h2>
			<p>One function sends each model call to your provider. The other runs each tool, or refuses it.</p>
			<p class="small">Another language? <a href={docPath('models-and-tools')}>Use the command line</a></p>
		</div>
		<div class="examples wide">
			<!-- CSS shows the chosen example, so this works without JavaScript. -->
			<fieldset aria-label="Language">
				{#each data.examples as { language }, i (language)}
					<label><input type="radio" name="language" value={language} checked={i === 0} />{language}</label>
				{/each}
			</fieldset>
			{#each data.examples as { language, html } (language)}
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<!-- Colored at build time from the README: src/lib/docs/docs.ts. -->
				<!-- eslint-disable-next-line svelte/no-at-html-tags -->
				<div class={['code', language]}><pre tabindex="0" aria-label="{language} example"><code>{@html html}</code></pre><button class="copy" type="button" hidden>Copy</button></div>
			{/each}
		</div>
		<div class="points">
			<div>
				<h3>Use any provider</h3>
				<p>Keep the agent you know and choose the model behind it, from any provider or your own server.</p>
				<p class="small"><a href={docPath('sessions')}>Check the reply format for long sessions</a></p>
			</div>
			<div>
				<h3>Monitor and control tool calls</h3>
				<p>Each tool request waits for your code. Log it, run it, or refuse it and tell the agent why.</p>
				<p class="small"><a href={docPath('code-mode')}>Tools inside the sandbox are off until you turn them on</a></p>
			</div>
		</div>
	</section>

	<section class="wrap grid pair reach" aria-labelledby="reach">
		<div>
			<h2 id="reach">Limit what an agent can reach</h2>
			<p>A bad command can only do damage where it runs. AgentTether runs the agent in a locked-down container, away from your files and the rest of your machine.</p>
			<p class="small"><a href={docPath('threat-model')}>See what the sandbox stops, and what it doesn’t</a></p>
		</div>
		<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
		<div class="table wide" role="region" aria-labelledby="reach" tabindex="0">
			<table>
				<thead><tr><td></td><th scope="col">Run directly</th><th scope="col">In the sandbox</th></tr></thead>
				<tbody>
					{#each limits as [what, direct, boxed] (what)}
						<tr><th scope="row">{what}</th><td>{direct}</td><td>{boxed}</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
		<div class="points">
			<div>
				<h3>Keep API keys away from agents</h3>
				<p>An agent that holds your key can leak it. Here it gets a placeholder. Your code keeps the real key and makes the call.</p>
				<p class="small"><a href={docPath('how-it-works')}>See how it works</a></p>
			</div>
		</div>
	</section>

	<section class="try" aria-labelledby="try">
		<div class="wrap grid">
			<div>
				<h2 id="try">Test it out</h2>
				<p>Build the image, then run one attempt with a stand-in model.</p>
				<a class="button primary" href="{docPath('quickstart')}#start-the-stand-in-model">Run one attempt</a>
			</div>
			<div class="code wide">
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<pre tabindex="0"><code>{data.commands}</code></pre>
				<button class="copy" type="button" hidden>Copy</button>
			</div>
		</div>
	</section>
</main>

<footer class="wrap">
	<p>Apache-2.0. <a href={docPath('security')}>Report a vulnerability</a>. Typeface: Geist, <a href={asset('/licenses/geist-OFL.txt' as never)}>OFL</a>.</p>
</footer>

<style>
	header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: 16px;
		height: 68px;
	}
	header b {
		font-size: 18px;
		font-weight: 650;
	}
	nav {
		display: flex;
		align-items: center;
		gap: 26px;
	}
	nav .button {
		padding: 6px 14px;
	}
	.hero {
		padding-block: 64px;
	}
	/* Both sides start at the top of their letters and end on their last baseline. */
	.hero > div {
		display: flex;
		flex-direction: column;
		justify-content: space-between;
	}
	h1,
	.how {
		text-box: trim-start cap alphabetic;
	}
	h1 {
		text-box-trim: trim-both;
	}
	.hero .small {
		text-box: trim-end cap alphabetic;
	}
	h1 {
		max-width: 12.5em;
		font-size: 63px;
		font-weight: 550;
		line-height: 1.04;
		letter-spacing: -0.035em;
	}
	.how {
		max-width: 36em;
		font-size: 19px;
		line-height: 1.4;
	}
	.go {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: 8px 14px;
		margin-top: 20px;
	}
	.small {
		margin-top: 12px;
		color: var(--sub);
		font-size: 15px;
	}
	h2 {
		margin-bottom: 14px;
		font-size: 26px;
		/* The letters start level with the top of the box beside them. */
		text-box: trim-start cap alphabetic;
	}
	h3 {
		margin-bottom: 6px;
		font-size: 17px;
	}
	.pair {
		grid-template-rows: auto 1fr;
		row-gap: 40px;
		padding-top: var(--section);
	}
	/* The box is beside both the introduction and the points about it. */
	.pair > .wide {
		grid-area: 1 / 2 / span 2 / span 2;
	}
	.points {
		display: grid;
		align-self: end;
		gap: 24px;
	}
	.points > div {
		padding-top: 20px;
		border-top: 1px solid var(--rule);
	}
	.points .small {
		margin-top: 8px;
	}
	.table {
		border: 1px solid var(--rule);
		border-radius: 8px;
		overflow-x: auto;
	}
	table {
		width: 100%;
		height: 100%;
		border-collapse: collapse;
	}
	th,
	td {
		padding: 16px;
		border-top: 1px solid var(--rule);
		font-weight: 400;
		text-align: left;
		vertical-align: top;
	}
	thead :is(th, td) {
		border-top: 0;
		font-weight: 600;
	}
	tbody th {
		font-weight: 600;
	}
	td:nth-child(2),
	th:nth-child(2) {
		color: var(--sub);
	}
	:is(td, th):last-child {
		background: var(--stage);
		font-weight: 600;
	}
	.examples {
		display: grid;
		grid-template-rows: 48px 1fr;
		border-radius: 8px;
		background: var(--code);
	}
	fieldset {
		display: flex;
		min-width: 0;
		margin: 0;
		padding: 0 4px;
		border: 0;
		border-bottom: 1px solid var(--rule);
	}
	label {
		position: relative;
		display: flex;
		align-items: center;
		padding: 0 12px;
		color: var(--sub);
		font-size: 15px;
		cursor: pointer;
	}
	label input {
		position: absolute;
		inset: 0;
		margin: 0;
		opacity: 0;
		cursor: pointer;
	}
	label:has(:checked) {
		box-shadow: 0 2px var(--ink);
		color: var(--ink);
		font-weight: 600;
	}
	@media (hover: hover) and (pointer: fine) {
		label:hover {
			color: var(--ink);
		}
	}
	label:has(:focus-visible) {
		border-radius: 4px;
		outline: 2px solid var(--ink);
		outline-offset: -4px;
	}
	/* The examples share one place, so that switching moves nothing. */
	.examples .code {
		grid-area: 2 / 1;
		min-width: 0;
		margin: 0;
		visibility: hidden;
	}
	/* Copy sits in the bar, beside the languages. */
	.examples .copy {
		top: -39px;
	}
	.code-sample:has([value='Go']:checked) .Go,
	.code-sample:has([value='Python']:checked) .Python,
	.code-sample:has([value='TypeScript']:checked) .TypeScript {
		visibility: visible;
	}
	/* The page ends on the same ground as the example run. */
	.try {
		margin-top: var(--section);
		padding-block: 72px;
		background: var(--stage);
	}
	.try .code {
		min-width: 0;
		margin: 0;
		background: var(--bg);
	}
	.try .button {
		margin-top: 20px;
	}
	footer p {
		max-width: none;
		padding-block: 32px;
		color: var(--sub);
		font-size: 15px;
	}
	@media (max-width: 1000px) {
		h1 {
			font-size: 52px;
		}
	}
	@media (max-width: 900px) {
		nav {
			gap: 16px;
		}
		.hero {
			row-gap: 32px;
			padding-block: 32px;
		}
		.pair {
			grid-template-rows: none;
			row-gap: 32px;
		}
		.pair > .wide {
			grid-area: auto;
		}
		.try {
			padding-block: 48px;
		}
		h1 {
			font-size: 36px;
		}
	}
	@media (max-width: 600px) {
		.reach :is(th, td) {
			padding: 10px;
			font-size: 15px;
		}
		.try .code code {
			padding-right: 48px;
		}
		.try .code pre {
			white-space: pre-wrap;
			overflow-wrap: anywhere;
		}
	}
	/* The same button is just below, in the introduction. */
	@media (max-width: 400px) {
		nav .button {
			display: none;
		}
	}
</style>
