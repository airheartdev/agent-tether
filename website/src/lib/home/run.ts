/** The example run on the home page: a model call, a tool call that waits for the visitor, a model call, an answer. */

export type Place =
	/** Inside the metal. */
	| 'home'
	/** Inside the sandbox, in front of its gap. */
	| 'inside'
	/** Outside the gap, waiting for a decision. */
	| 'gate'
	/** At the provider or at the visitor's code. */
	| 'arrived';

export interface RunState {
	status: string;
	log: { call: string; result: string }[];
	deciding: boolean;
	place: Place;
	gap: 'model' | 'tool' | undefined;
	/** The agent is waiting for a model. */
	thinking: boolean;
	/** Which way data moves on the tether. */
	flow: 'out' | 'in' | undefined;
}

/** What a finished run looks like. It is also the page's content without JavaScript. */
export const finished: RunState = {
	status: 'Done',
	log: [
		{ call: '1. Model call', result: 'Sent it to Anthropic. Returned the reply.' },
		{ call: '2. Tool call: lookup', result: 'Ran it. Returned “Example facts about Example.”' },
		{ call: '3. Model call', result: 'Sent it to Anthropic. Returned the reply.' },
		{ call: '4. Answer', result: '“Summary: Example facts about Example.”' }
	],
	deciding: false,
	place: 'home',
	gap: undefined,
	thinking: false,
	flow: undefined
};

export type Wait = (ms: number, signal: AbortSignal) => Promise<void>;

const wait: Wait = (ms, signal) =>
	new Promise((resolve, reject) => {
		if (signal.aborted) return reject(signal.reason);
		const timer = setTimeout(resolve, ms);
		signal.addEventListener('abort', () => (clearTimeout(timer), reject(signal.reason)), { once: true });
	});

export function createRun(options: { provider: () => string; onchange: (state: RunState) => void; wait?: Wait }) {
	const pause = options.wait ?? wait;
	let current: AbortController | undefined;
	let decide: ((allow: boolean) => void) | undefined;

	async function play(signal: AbortSignal) {
		let state: RunState = { ...finished, status: 'Starting', log: [] };
		const set = (change: Partial<RunState>) => {
			if (signal.aborted) throw signal.reason;
			options.onchange((state = { ...state, ...change }));
		};
		const write = (call: string, result: string) => ({
			log: [...state.log.filter((line) => line.call !== call), { call, result }]
		});
		const back = async () => {
			set({ place: 'inside', flow: undefined, thinking: false });
			await pause(480, signal);
			set({ place: 'home' });
			await pause(420, signal);
		};
		const model = async (call: string) => {
			set({ status: 'Waiting for the model', place: 'inside', gap: 'model', ...write(call, `Sending to ${options.provider()}…`) });
			await pause(300, signal);
			set({ place: 'arrived', thinking: true, flow: 'out' });
			await pause(1500, signal);
			set({ flow: 'in' });
			await pause(1500, signal);
			set(write(call, `Sent it to ${options.provider()}. Returned the reply.`));
			await back();
		};

		set({});
		await pause(700, signal);
		await model('1. Model call');

		const tool = '2. Tool call: lookup';
		set({ status: 'Asking for a tool', place: 'inside', gap: 'tool', ...write(tool, 'Waiting for you to allow or refuse it.') });
		await pause(300, signal);
		set({ place: 'gate' });
		await pause(380, signal);
		const allowed = await new Promise<boolean>((resolve, reject) => {
			decide = resolve;
			signal.addEventListener('abort', () => reject(signal.reason), { once: true });
			set({ status: 'Waiting for you', deciding: true });
		});
		decide = undefined;
		if (allowed) {
			set({ status: 'Running the tool', deciding: false, place: 'arrived', ...write(tool, 'Allowed. Running it…') });
			await pause(450, signal);
			set({ flow: 'in' });
			await pause(1050, signal);
		}
		set({ status: allowed ? 'Tool finished' : 'Refused', deciding: false, ...write(tool, allowed ? 'Ran it. Returned “Example facts about Example.”' : 'Refused it. Returned an error.') });
		await back();

		await model('3. Model call');
		set({
			status: 'Done',
			gap: undefined,
			...write('4. Answer', allowed ? '“Summary: Example facts about Example.”' : 'The agent answers without the tool’s result.')
		});
	}

	function stop() {
		current?.abort(new DOMException('The run was stopped', 'AbortError'));
		current = undefined;
		decide = undefined;
	}
	return {
		/** Starts a run, and stops the one before it. */
		start() {
			stop();
			const { signal } = (current = new AbortController());
			return play(signal).catch((error: unknown) => {
				if (!signal.aborted) throw error;
			});
		},
		decide: (allow: boolean) => decide?.(allow),
		stop
	};
}
