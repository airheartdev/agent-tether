package agenttether

// The codecs check a CLI's own prompt text by hash. These tests use text
// written for them in the CLI's layout and pin its hash, so the repository does
// not carry the vendors' prompts. The container suite checks the real text.

func syntheticClaudeEnv(dir, platform, shell, osVersion string) string {
	return "<system-reminder>\n# Environment\nSynthetic environment for tests: \n" +
		" - Primary working directory: " + dir + "\n" +
		" - Is a git repository: false\n" +
		" - Platform: " + platform + "\n" +
		" - Shell: " + shell + "\n" +
		" - OS Version: " + osVersion + "\n" +
		" - Example rule with `code` and an apostrophe's escape.\n</system-reminder>"
}

func syntheticCodexSkills(root string) string {
	return "<skills_instructions>\n## Skills\nSynthetic skill list for tests.\n### Skill roots\n- `r0` = `" + root + "`\n### Available skills\n" +
		"- example-one: First made-up skill. (file: r0/example-one/SKILL.md)\n" +
		"- example-two: Second made-up skill—with 'quotes'. (file: r0/example-two/SKILL.md)\n</skills_instructions>"
}

const syntheticCodexPermissions = "<permissions instructions>\nSynthetic permissions for tests: `sandbox_mode` is `read-only`.\nNothing is approved.\n</permissions instructions>"

// withSyntheticVendorText makes p's codec expect the synthetic text above, as
// the pinned Linux CLI would send it.
func withSyntheticVendorText(p Profile) *wireCodec {
	c := p.Codec.(*wireCodec)
	c.fp.claudeEnv = fingerprint(syntheticClaudeEnv("/tmp/cli", "linux", "bash", "Linux KERNEL"))
	c.fp.codexSkills = fingerprint(syntheticCodexSkills("/tmp/cli/skills/.system"))
	c.fp.codexPerm = fingerprint(syntheticCodexPermissions)
	return c
}
