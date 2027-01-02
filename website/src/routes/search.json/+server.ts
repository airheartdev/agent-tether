import { json } from '@sveltejs/kit';
import { docs } from '#lib/server/site.ts';

export const prerender = true;
export const trailingSlash = 'never';
export const GET = () => json(docs.searchIndex());
