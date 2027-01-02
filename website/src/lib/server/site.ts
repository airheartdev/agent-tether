import { resolve as resolvePath } from 'node:path';
import { resolve } from '$app/paths';
import { createDocs } from '#lib/docs/docs.ts';

/** The repository's docs. The build runs in website/, one level below them. */
export const docs = createDocs(resolvePath('..'), resolve('/').replace(/\/$/, ''));
