<script lang="ts">
	import { onMount } from 'svelte';
	import { asset } from '$app/paths';
	import { copyButtons } from '#lib/copy.ts';
	import { docPath } from '#lib/paths.ts';
	import LiveRun from '#lib/home/LiveRun.svelte';
	let { data } = $props();
	let main: HTMLElement;
	onMount(() => copyButtons(main));

	const title = 'AgentTether: sandbox Claude Code or Codex';
	const description =
		'Sandbox Claude Code or Codex. Each model and tool call comes to your code first. Send it to any provider, log it, change it or refuse it.';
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
	<div class="wrap hero">
		<h1>Sandbox Claude Code or Codex. Control every model and tool call.</h1>
		<div>
			<p class="how">Each call comes to your code first. Send it to any provider, log it, change it or refuse it.</p>
			<p class="go"><a class="button primary" href={docPath('quickstart')}>Try it locally</a> No API key needed</p>
			<p class="small">Prerelease {data.release}. Not for production use yet.</p>
		</div>
	</div>

	<LiveRun />

	<div class="wrap features">
		<section>
			<h2>Keep your keys outside</h2>
			<p>In a plain container, the agent still needs your API key. One bad instruction in a file it reads, and that key can leak. AgentTether gives the agent a placeholder. Your code holds the real key and makes the call.</p>
			<p class="small"><a href={docPath('how-it-works')}>See how it works</a></p>
		</section>
		<section>
			<h2>Use any provider</h2>
			<p>Claude Code and Codex are each built for their maker’s API. Here, your code answers the model call, so you pick what’s behind it: Anthropic, OpenAI or a model you host. Switch models and keep the agent you know.</p>
			<p class="small"><a href={docPath('sessions')}>Long sessions need Anthropic or OpenAI format replies</a></p>
		</section>
		<section>
			<h2>Stop a tool before it runs</h2>
			<p>By the time you read an agent’s log, the tool has already run. With AgentTether, the request waits for your code. Run it, or refuse it and tell the agent why.</p>
			<p class="small"><a href={docPath('code-mode')}>Tools inside the sandbox are off until you turn them on</a></p>
		</section>
	</div>

	<div class="wrap try">
		<section>
			<h2>Watch a tool call stop at your code</h2>
			<p>Build the image, then run one attempt with a stand-in model. No API key needed.</p>
			<div class="code">
				<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
				<pre tabindex="0"><code>{data.commands}</code></pre>
				<button class="copy" type="button" hidden>Copy</button>
			</div>
			<a class="button primary" href="{docPath('quickstart')}#start-the-stand-in-model">Run one attempt</a>
		</section>
		<section>
			<h2>Before you rely on it</h2>
			<p>This is a prerelease. It hasn’t been tested on a production server, and an independent security review is still to come. The sandbox’s network is off in this release; a setting to allow it is planned.</p>
			<p class="small"><a href={docPath('threat-model')}>Read the threat model</a></p>
		</section>
	</div>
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
		display: grid;
		grid-template-columns: 1.25fr 1fr;
		gap: 48px;
		align-items: end;
		padding-top: 20px;
		padding-bottom: 30px;
	}
	h1 {
		max-width: 12.5em;
		font-size: 50px;
		font-weight: 550;
		line-height: 1.04;
		letter-spacing: -0.035em;
	}
	.how {
		max-width: 36em;
		font-size: 20px;
		line-height: 1.4;
	}
	.go {
		display: flex;
		align-items: center;
		gap: 14px;
		margin-top: 16px;
	}
	.small {
		margin-top: 10px;
		color: var(--sub);
		font-size: 15px;
	}
	.features {
		display: grid;
		grid-template-columns: repeat(3, minmax(0, 1fr));
		gap: 48px;
		padding-top: 72px;
	}
	h2 {
		margin-bottom: 12px;
		font-size: 23px;
	}
	.try {
		display: grid;
		grid-template-columns: 1.15fr 1fr;
		gap: 64px;
		padding-top: 80px;
		padding-bottom: 72px;
	}
	.try section {
		min-width: 0;
	}
	.try p {
		max-width: 60ch;
	}
	footer {
		padding-top: 20px;
		padding-bottom: 32px;
		color: var(--sub);
		font-size: 15px;
	}
	@media (max-width: 900px) {
		nav {
			gap: 16px;
		}
		.hero,
		.features,
		.try {
			grid-template-columns: minmax(0, 1fr);
			gap: 22px;
		}
		.features,
		.try {
			gap: 40px;
			padding-top: 52px;
		}
		h1 {
			font-size: 36px;
		}
	}
	@media (max-width: 600px) {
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
