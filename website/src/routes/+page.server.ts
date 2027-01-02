import { docs } from '#lib/server/site.ts';

export const load = () => ({ release: docs.release(), commands: docs.buildCommands() });
