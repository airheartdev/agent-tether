package conformance_test

import tether "github.com/airheartdev/agent-tether"

// Runtimes for this package's tests, admitted the way a host admits them.
var (
	runscForTest = tether.AdmittedRuntime{}
	runcForTest  = admitForTest(tether.RuntimeRunc)
)

func admitForTest(name string) tether.AdmittedRuntime {
	rt, err := tether.RuntimePolicy{AllowRunc: true, AllowInsecureDev: true}.Admit(name)
	if err != nil {
		panic("tests need " + name + ": unset " + tether.ProductionEnvVar + ": " + err.Error())
	}
	return rt
}
