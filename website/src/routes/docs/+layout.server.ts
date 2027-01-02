import { docs } from '#lib/server/site.ts';

export const load = () => ({ groups: docs.listDocs() });
