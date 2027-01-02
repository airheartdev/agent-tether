import { docs } from '#lib/server/site.ts';

export const entries = () => docs.listDocs().flatMap((group) => group.docs.map(({ slug }) => ({ slug })));
export const load = async ({ params }) => ({ doc: await docs.loadDoc(params.slug) });
