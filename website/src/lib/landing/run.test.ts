import { expect, test } from 'vitest';
import { createRun, finished, type RunState } from './run.ts';

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
async function until(check: () => boolean) {
	for (let i = 0; i < 500 && !check(); i++) await tick();
	expect(check()).toBe(true);
}
function setup() {
	const states: RunState[] = [];
	const at = { provider: 'Anthropic' };
	const run = createRun({
		provider: () => at.provider,
		onchange: (state) => states.push(state),
		wait: async (_ms, signal) => {
			await tick();
			if (signal.aborted) throw signal.reason;
		}
	});
	return { states, at, run, last: () => states.at(-1)! };
}

test('allowing the tool gives the finished run that the page shows without JavaScript', async () => {
	const { run, last } = setup();
	const done = run.start();
	await until(() => last().deciding);
	expect(last().place).toBe('gate');
	run.decide(true);
	await done;
	expect(last()).toEqual(finished);
});
test('refusing the tool never reaches the code', async () => {
	const { run, last, states } = setup();
	const done = run.start();
	await until(() => last().deciding);
	const before = states.length;
	run.decide(false);
	await done;
	expect(states.slice(before).some((s) => s.gap === 'tool' && s.place === 'arrived')).toBe(false);
	expect(last().log[1]?.result).toBe('Refused it. Returned an error.');
	expect(last().deciding).toBe(false);
});
test('a provider picked during a call is the one in the log', async () => {
	const { run, last, at } = setup();
	void run.start();
	await until(() => last().thinking);
	at.provider = 'OpenAI';
	await until(() => last().deciding);
	expect(last().log[0]?.result).toBe('Sent it to OpenAI. Returned the reply.');
	run.stop();
});
test('starting again leaves one run', async () => {
	const { run, last, states } = setup();
	void run.start();
	await until(() => last().deciding);
	const second = run.start();
	await until(() => last().deciding && last().log.length === 2 && states.filter((s) => s.status === 'Starting').length === 2);
	run.decide(true);
	await second;
	expect(last().log).toHaveLength(4);
});
test('a second press of Allow, and a stopped run, change nothing', async () => {
	const { run, last, states } = setup();
	void run.start();
	await until(() => last().deciding);
	run.stop();
	const count = states.length;
	run.decide(true);
	for (let i = 0; i < 5; i++) await tick();
	expect(states).toHaveLength(count);
});
