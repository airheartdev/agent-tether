import { docs } from '#lib/server/site.ts';

export const load = async () => ({ release: docs.release(), commands: docs.buildCommands(), examples: await docs.appExamples() });
