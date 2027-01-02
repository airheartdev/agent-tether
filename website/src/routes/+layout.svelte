<script lang="ts">
	import '../app.css';
	import font from '@fontsource-variable/geist/files/geist-latin-wght-normal.woff2?url';
	let { children } = $props();
</script>

<svelte:head>
	<link rel="preload" href={font} as="font" type="font/woff2" crossorigin="anonymous" />
</svelte:head>

<a class="skip" href="#main">Skip to content</a>
{@render children()}
