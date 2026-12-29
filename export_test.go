package agenttether

// Runtimes for tests in package agenttether_test, which cannot reach the
// unexported in-package values. Tests in other packages use RuntimePolicy.
var (
	RunscForTest       = runscForTest
	RuncForTest        = runcForTest
	InsecureDevForTest = insecureDevForTest
)
