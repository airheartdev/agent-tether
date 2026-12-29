package agenttether

// fakeDockerSkipGlobalFlags is spliced at the top of each compiled fake
// docker CLI's main. dockerCommand prefixes every docker call with
// --host=unix://<socket> and --config=<dir>, so the fakes drop those leading
// global flags before reading os.Args[1] as the subcommand. It uses no
// imports so it fits any fake's import list.
const fakeDockerSkipGlobalFlags = `
	for len(os.Args) > 1 && ((len(os.Args[1]) > 7 && os.Args[1][:7] == "--host=") || (len(os.Args[1]) > 9 && os.Args[1][:9] == "--config=")) {
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}`
