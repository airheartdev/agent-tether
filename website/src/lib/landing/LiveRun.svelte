<script lang="ts">
	import { onMount, tick } from 'svelte';
	import still from './still.webp';
	import { createRun, finished, type RunState } from './run.ts';
	import { createScene, type Layout, type Scene } from './scene.ts';

	const providers = [
		{ label: 'Anthropic', name: 'Anthropic' },
		{ label: 'OpenAI', name: 'OpenAI' },
		{ label: 'Your own endpoint', name: 'your own endpoint' }
	];
	let provider = $state('Anthropic');
	// Without JavaScript the page keeps this finished run.
	let run = $state.raw<RunState>(finished);
	let live = $state(false);
	let drawn = $state(false);
	let paused = $state(false);
	let scene: Scene | undefined;

	let stage: HTMLElement;
	let canvas: HTMLCanvasElement;
	let box: HTMLElement;
	let modelGap: HTMLElement;
	let toolGap: HTMLElement;
	let gate: HTMLElement;
	let picture: HTMLElement;
	let toolSocket: HTMLElement;
	let again: HTMLButtonElement;
	let player: ReturnType<typeof createRun>;

	function layout(): Layout {
		const origin = stage.getBoundingClientRect();
		const middle = (element: Element) => {
			const r = element.getBoundingClientRect();
			return { x: r.left + r.width / 2 - origin.left, y: r.top + r.height / 2 - origin.top };
		};
		const r = box.getBoundingClientRect();
		const gaps = { model: middle(modelGap), tool: middle(toolGap) };
		const bottom = r.bottom - origin.top;
		return {
			box: { x: r.left - origin.left, y: r.top - origin.top, width: r.width, height: r.height },
			center: middle(picture),
			gaps,
			gate: middle(gate),
			sockets: { model: middle(stage.querySelector('input:checked')!), tool: middle(toolSocket) },
			down: Math.abs(gaps.model.y - bottom) < 1
		};
	}

	onMount(() => {
		scene = createScene(canvas, layout, () => (drawn = false));
		drawn = scene !== undefined;
		live = true;
		player = createRun({
			provider: () => provider,
			onchange: (state) => {
				run = state;
				scene?.set(state);
			}
		});
		void player.start();
		return () => {
			player.stop();
			scene?.destroy();
			scene = undefined;
		};
	});

	function restart() {
		stage.scrollIntoView({ block: 'nearest' });
		void player.start();
	}
	async function decide(yes: boolean) {
		const focused = document.activeElement?.closest('.decide');
		player.decide(yes);
		// The buttons go away, so keyboard focus moves to a control that stays.
		await tick();
		if (focused) again.focus({ preventScroll: true });
	}
</script>

<section class="band" aria-label="Example run">
	<div class="stage" bind:this={stage}>
		<div class="box" bind:this={box}>
			<i class="top"></i><i class="left"></i><i class="bottom"></i>
			<i class="wall one"></i><i class="wall two"></i><i class="wall three"></i><i class="wall four"></i>
			<span class="gap model" bind:this={modelGap}></span><span class="gap tool" bind:this={toolGap}></span><span class="gate" bind:this={gate}></span>
			<img bind:this={picture} class={{ hide: drawn }} src={still} alt="" width="620" height="460" />
			<p class="name">Sandbox</p>
			<p class="status">{run.status}</p>
		</div>
		<fieldset class="models" disabled={!live}>
			<legend>Model calls</legend>
			{#each providers as option (option.name)}
				<label><input type="radio" name="provider" value={option.name} bind:group={provider} />{option.label}</label>
			{/each}
		</fieldset>
		<div class="tools">
			<p class="title">Tool calls</p>
			<p class="row"><span class="socket" bind:this={toolSocket}></span>Your code</p>
			<div class={['decide', run.deciding && 'show']} inert={!run.deciding}>
				<button class="button primary" type="button" onclick={() => decide(true)}>Allow</button>
				<button class="button" type="button" onclick={() => decide(false)}>Refuse</button>
			</div>
		</div>
		<canvas bind:this={canvas} class={{ hide: !drawn }} aria-hidden="true"></canvas>
	</div>
</section>

<section class="wrap grid log">
	<div>
		<h2>What your code saw</h2>
		<p>An example run with a stand-in model and tool. Nothing leaves this page.</p>
		<div class="controls">
			<button class={['button', !live && 'hide']} type="button" bind:this={again} onclick={restart}>Run again</button>
			{#if drawn}
				<button class="pause" type="button" data-motion={paused ? 'off' : 'on'} onclick={() => scene?.settle((paused = !paused))}>{paused ? 'Resume motion' : 'Pause motion'}</button>
			{/if}
		</div>
	</div>
	<div class="wide" aria-live="polite">
		<dl>
			{#each run.log as line (line.call)}
				<div>
					<dt>{line.call}</dt>
					<dd>{line.result}</dd>
				</div>
			{/each}
		</dl>
	</div>
</section>

<style>
	.band {
		background: var(--stage);
		overflow: hidden;
	}
	.stage {
		/* How far down the wall its two gaps are. */
		--one: 27%;
		--two: 77%;
		position: relative;
		height: 548px;
		max-width: 1376px;
		margin: 0 auto;
	}
	canvas {
		position: absolute;
		inset: 0;
		width: 100%;
		height: 100%;
		pointer-events: none;
	}
	.hide {
		visibility: hidden;
	}
	.box {
		position: absolute;
		left: 32px;
		top: 32px;
		bottom: 32px;
		/* Leaves the third column, where the sockets start, and a gap before it. */
		width: 50%;
	}
	.box i {
		position: absolute;
		background: var(--ink);
	}
	.top,
	.bottom {
		left: 0;
		right: 0;
		height: 1.5px;
	}
	.top {
		top: 0;
	}
	.bottom {
		bottom: 0;
	}
	.left {
		left: 0;
		top: 0;
		bottom: 0;
		width: 1.5px;
	}
	.wall {
		right: 0;
		width: 1.5px;
	}
	.one {
		top: 0;
		height: calc(var(--one) - 30px);
	}
	.two {
		top: calc(var(--one) + 30px);
		height: calc(var(--two) - var(--one) - 60px);
	}
	.three {
		top: calc(var(--two) + 30px);
		bottom: 0;
	}
	.four {
		display: none;
	}
	.gap {
		position: absolute;
		right: 0;
	}
	.gap.model {
		top: var(--one);
	}
	.gap.tool {
		top: var(--two);
	}
	.gate {
		position: absolute;
		right: -112px;
		top: var(--two);
	}
	.box img {
		position: absolute;
		left: 46%;
		top: 52%;
		width: 78%;
		height: auto;
		transform: translate(-50%, -50%);
	}
	.name,
	.status {
		position: absolute;
		left: 18px;
		font-size: 15px;
		line-height: 1.35;
	}
	.name {
		top: 16px;
		font-weight: 600;
	}
	.status {
		bottom: 16px;
	}
	.models,
	.tools {
		position: absolute;
		/* The third column of .grid. */
		left: calc((100% - 160px) * 2 / 3 + 128px);
		margin: 0;
		padding: 0;
		border: 0;
		min-width: 0;
	}
	.models {
		top: 52px;
	}
	.tools {
		/* The socket is level with the second gap. */
		top: calc(32px + (100% - 64px) * 0.77 - 59px);
	}
	legend,
	.title {
		height: 32px;
		padding: 0;
		font-weight: 600;
	}
	label,
	.row {
		display: flex;
		align-items: center;
		gap: 14px;
		width: max-content;
		height: 54px;
		padding-right: 12px;
	}
	label {
		cursor: pointer;
	}
	input,
	.socket {
		flex: none;
		width: 46px;
		height: 46px;
		margin: 0;
		appearance: none;
		border: 1.5px solid var(--control);
		border-radius: 50%;
		background: color-mix(in srgb, var(--ink) 4%, transparent);
		cursor: inherit;
		transition: border-color 160ms ease;
	}
	input:checked {
		border: 2.5px solid var(--ink);
	}
	@media (hover: hover) and (pointer: fine) {
		label:hover input {
			border-color: var(--ink);
		}
	}
	.decide {
		position: absolute;
		left: -128px;
		top: 93px;
		display: flex;
		gap: 8px;
		opacity: 0;
		visibility: hidden;
		transform: translateY(-4px);
		transition:
			opacity 140ms ease,
			transform 140ms var(--ease-out),
			visibility 0s 140ms;
	}
	.decide.show {
		opacity: 1;
		visibility: visible;
		transform: none;
		transition-duration: 200ms, 200ms, 0s;
		transition-delay: 0s;
	}

	.log {
		padding-top: 64px;
	}
	.pause {
		padding: 0;
		border: 0;
		background: none;
		cursor: pointer;
		text-decoration: underline;
		text-decoration-color: var(--control);
		text-decoration-thickness: 1px;
		text-underline-offset: 4px;
	}
	@media (hover: hover) and (pointer: fine) {
		.pause:hover {
			text-decoration-color: var(--ink);
			text-decoration-thickness: 2px;
		}
	}
	@media (prefers-reduced-motion: reduce) {
		.pause {
			display: none;
		}
	}
	h2 {
		margin-bottom: 14px;
		font-size: 26px;
		text-box: trim-start cap alphabetic;
	}
	.controls {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: 8px 20px;
		margin-top: 20px;
	}
	dl {
		/* Room for all four lines, so the page below does not move. */
		min-height: 184px;
		margin: 0;
	}
	dl div {
		display: grid;
		grid-template-columns: repeat(2, minmax(0, 1fr));
		gap: 48px;
		padding: 10px 0;
		border-top: 1px solid var(--rule);
	}
	dd {
		margin: 0;
	}

	@media (max-width: 900px) {
		.stage {
			height: 600px;
		}
		.box {
			left: 18px;
			right: 18px;
			top: 18px;
			bottom: auto;
			width: auto;
			height: 318px;
		}
		/* The gaps move to the bottom wall. */
		.bottom {
			display: none;
		}
		.wall {
			right: auto;
			top: auto;
			bottom: 0;
			height: 1.5px;
		}
		.one {
			right: 0;
			height: 100%;
			width: 1.5px;
		}
		.two {
			display: none;
		}
		.three {
			left: 56px;
			width: calc(62% - 86px);
		}
		.four {
			display: block;
			left: calc(62% + 30px);
			right: 0;
			width: auto;
		}
		.gap {
			right: auto;
			top: auto !important;
			bottom: 0;
		}
		.gap.model {
			left: 23px;
		}
		.gap.tool,
		.gate {
			left: 62%;
		}
		.gate {
			right: auto;
			top: auto;
			bottom: -46px;
		}
		.box img {
			left: 50%;
		}
		.status {
			left: auto;
			right: 14px;
			bottom: 12px;
		}
		.models,
		.tools {
			left: 18px;
			top: 392px;
		}
		.tools {
			left: calc(18px + (100% - 36px) * 0.62 - 23px);
		}
		legend,
		.title {
			padding-left: 58px;
		}
		label,
		.row {
			gap: 12px;
			padding-right: 0;
		}
		.decide {
			left: auto;
			right: 0;
			top: 92px;
		}
		.log {
			padding-top: 40px;
		}
		dl div {
			gap: 14px;
		}
		dl {
			min-height: 250px;
		}
	}
	@media (max-width: 420px) {
		.status {
			top: 38px;
			bottom: auto;
			left: 18px;
			right: auto;
		}
	}
	@media (max-width: 360px) {
		.decide .button {
			padding: 8px 11px;
		}
	}
	@media (prefers-reduced-motion: reduce) {
		.decide {
			transform: none;
		}
	}
</style>
