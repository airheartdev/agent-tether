/** Every page of the site, in reading order. A file in docs/ that is missing here fails the build. */
export interface ManifestGroup {
	title: string;
	docs: { slug: string; title: string; file: string; about: string }[];
}

const doc = (slug: string, title: string, about: string, file = `docs/${slug}.md`) => ({ slug, title, file, about });

export const manifest: ManifestGroup[] = [
	{
		title: 'Start',
		docs: [
			doc('quickstart', 'Quickstart', 'Run one attempt on your machine. No API key.'),
			doc('how-it-works', 'How it works', 'What runs where, and what stays with you.'),
			doc('macos', 'macOS', 'Develop on a Mac with Docker Desktop.')
		]
	},
	{
		title: 'Build',
		docs: [
			doc('models-and-tools', 'Models and tools', 'Answer model calls and run tools, from any language.'),
			doc('sessions', 'Sessions', 'Send more messages to an agent that keeps running.'),
			doc('service-and-clients', 'Python and TypeScript', 'Run a local service and call it from your app.'),
			doc('code-mode', 'Code mode', 'Let the agent run Python inside the sandbox.'),
			doc('usage-and-errors', 'Usage and errors', 'Count tokens, and decide when to retry.'),
			doc('custom-profiles', 'Custom profiles', 'Run an agent other than Claude Code or Codex.')
		]
	},
	{
		title: 'Run',
		docs: [
			doc('production-gvisor', 'Production with gVisor', 'Set up a Linux host and check it before you deploy.'),
			doc('telemetry', 'Telemetry', 'Export traces and metrics with OpenTelemetry.'),
			doc('images-and-releases', 'Images and releases', 'Build for another architecture and verify a release.'),
			doc('vendor-terms', 'Vendor terms', 'What to check in the terms of each agent CLI.')
		]
	},
	{
		title: 'Security',
		docs: [
			doc('security', 'Security policy', 'What is promised, and how to report a problem.', 'SECURITY.md'),
			doc('threat-model', 'Threat model', 'What the sandbox stops and what it does not.'),
			doc('security-review', 'Review packet', 'Where an outside reviewer should start.', 'SECURITY-REVIEW.md')
		]
	},
	{
		title: 'Reference',
		docs: [
			doc('protocol', 'Protocol', 'Each message between the host and the sandbox.', 'PROTOCOL.md'),
			doc('session-internals', 'Session internals', 'How a session orders, cancels and counts work.'),
			doc('code-mode-internals', 'Code mode internals', 'The exact rules for programs and their output.'),
			doc('service-internals', 'Service internals', 'The rules between the service and its clients.'),
			doc('gvisor-internals', 'gVisor internals', 'Container flags and startup checks.')
		]
	},
	{
		title: 'Contribute',
		docs: [
			doc('testing', 'Testing', 'Run the test suites.'),
			doc('cli-upgrade', 'CLI upgrades', 'Move a profile to a new CLI version.'),
			doc('release', 'Releases', 'The checklist for a new release.')
		]
	}
];
