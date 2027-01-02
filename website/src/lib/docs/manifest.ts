/** Every page of the site, in reading order. A file in docs/ that is missing here fails the build. */
export interface ManifestGroup {
	title: string;
	docs: { slug: string; title: string; file: string }[];
}

const doc = (slug: string, title: string, file = `docs/${slug}.md`) => ({ slug, title, file });

export const manifest: ManifestGroup[] = [
	{
		title: 'Start',
		docs: [doc('quickstart', 'Quickstart'), doc('how-it-works', 'How it works'), doc('macos', 'macOS')]
	},
	{
		title: 'Build',
		docs: [
			doc('models-and-tools', 'Models and tools'),
			doc('sessions', 'Sessions'),
			doc('code-mode', 'Code mode'),
			doc('service-and-clients', 'Service and clients'),
			doc('usage-and-errors', 'Usage and errors'),
			doc('custom-profiles', 'Custom profiles')
		]
	},
	{
		title: 'Run',
		docs: [
			doc('production-gvisor', 'Production with gVisor'),
			doc('telemetry', 'Telemetry'),
			doc('images-and-releases', 'Images and releases'),
			doc('vendor-terms', 'Vendor terms')
		]
	},
	{
		title: 'Security',
		docs: [
			doc('security', 'Security policy', 'SECURITY.md'),
			doc('threat-model', 'Threat model'),
			doc('security-review', 'Review packet', 'SECURITY-REVIEW.md'),
			doc('protocol', 'Protocol', 'PROTOCOL.md')
		]
	},
	{
		title: 'Contribute',
		docs: [
			doc('testing', 'Testing'),
			doc('session-internals', 'Session internals'),
			doc('cli-upgrade', 'CLI upgrades'),
			doc('release', 'Releases')
		]
	}
];
