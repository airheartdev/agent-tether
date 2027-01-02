import { resolve } from '$app/paths';

/** A docs page's address, as GitHub Pages serves it: with a slash at the end. */
export const docPath = (slug?: string) => `${slug ? resolve('/docs/[slug]', { slug }) : resolve('/docs')}/`;
