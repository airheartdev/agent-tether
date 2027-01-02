import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

export default defineConfig({
	plugins: [
		await sveltekit({
			adapter: adapter(),
			// GitHub Pages serves the site below the repository's name.
			paths: { base: '/agent-tether' },
			// Everything the page loads comes from this site. Nothing is inline except
			// SvelteKit's start script, which the policy names by its hash.
			csp: {
				mode: 'hash',
				directives: {
					'default-src': ['none'],
					'script-src': ['self'],
					'style-src': ['self'],
					// SvelteKit hides its page announcer with this one style attribute.
					'style-src-attr': ['unsafe-hashes', 'sha256-S8qMpvofolR8Mpjy4kQvEm7m1q8clzU4dfDH0AmvZjo='],
					'img-src': ['self', 'data:'],
					'font-src': ['self'],
					'connect-src': ['self'],
					'base-uri': ['none'],
					'form-action': ['none']
				}
			},
			prerender: { handleHttpError: 'fail', handleMissingId: 'fail', handleUnseenRoutes: 'fail' }
		})
	],
	build: { assetsInlineLimit: 0 }
});
