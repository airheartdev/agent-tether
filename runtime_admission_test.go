package agenttether

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Runtime admission is one table: every runtime name, under every operator
// policy, in and out of production. See SECURITY.md "Runtime admission".
func TestRuntimeAdmissionTable(t *testing.T) {
	type want struct {
		name string // admitted runtime name, "" when refused
		errs []error
	}
	refusedRunc := want{errs: []error{ErrConfig, ErrRuntimePinned}}
	refusedDev := want{errs: []error{ErrConfig, ErrInsecureDev}}
	unknown := want{errs: []error{ErrConfig}}
	gvisor := want{name: RuntimeRunsc}
	policies := map[string]RuntimePolicy{
		"none":         {},
		"runc":         {AllowRunc: true},
		"insecure-dev": {AllowInsecureDev: true},
		"both":         {AllowRunc: true, AllowInsecureDev: true},
	}
	for _, production := range []bool{false, true} {
		for policyName, policy := range policies {
			cases := map[string]want{
				"":                 gvisor,
				RuntimeRunsc:       gvisor,
				RuntimeRunc:        refusedRunc,
				RuntimeInsecureDev: refusedDev,
				"kata":             unknown,
				"RUNSC":            unknown,
				" runc":            unknown,
			}
			if !production && policy.AllowRunc {
				cases[RuntimeRunc] = want{name: RuntimeRunc}
			}
			if !production && policy.AllowInsecureDev {
				cases[RuntimeInsecureDev] = want{name: RuntimeInsecureDev}
			}
			for name, w := range cases {
				label := "dev"
				if production {
					label = "production"
				}
				t.Run(label+"/"+policyName+"/"+name, func(t *testing.T) {
					if production {
						t.Setenv(ProductionEnvVar, "")
					} else {
						unsetProductionEnv(t)
					}
					got, err := policy.Admit(name)
					if w.name == "" {
						require.Equal(t, AdmittedRuntime{}, got, "a refusal hands out no runtime")
						for _, target := range w.errs {
							require.ErrorIs(t, err, target)
						}
						if len(w.errs) == 1 {
							require.NotErrorIs(t, err, ErrRuntimePinned)
							require.NotErrorIs(t, err, ErrInsecureDev)
						}
						return
					}
					require.NoError(t, err)
					require.Equal(t, w.name, got.Name())
					require.NoError(t, got.launchable())
				})
			}
		}
	}
}

// A runtime admitted before the process was marked production does not
// launch after it, at any launch boundary, and code mode is refused in
// production under every runtime. See SECURITY.md "Runtime admission".
func TestAdmittedRuntimeIsAskedAgainAtLaunch(t *testing.T) {
	unsetProductionEnv(t)
	both := RuntimePolicy{AllowRunc: true, AllowInsecureDev: true}
	runc, err := both.Admit(RuntimeRunc)
	require.NoError(t, err)
	dev, err := both.Admit(RuntimeInsecureDev)
	require.NoError(t, err)
	gvisor, err := both.Admit("")
	require.NoError(t, err)
	require.Equal(t, AdmittedRuntime{}, gvisor, "the zero value is gVisor")

	require.NoError(t, runc.containerised())
	require.ErrorIs(t, dev.containerised(), ErrConfig, "insecure-dev has no container")
	require.NoError(t, dev.launchable())
	require.True(t, runc.confinesPrograms())
	require.False(t, gvisor.confinesPrograms())
	require.False(t, dev.confinesPrograms())
	require.NoError(t, runc.admitsCodeMode(true))
	require.ErrorIs(t, gvisor.admitsCodeMode(true), ErrProgramConfinement)
	require.ErrorIs(t, dev.admitsCodeMode(true), ErrProgramConfinement)
	require.NoError(t, gvisor.admitsCodeMode(false))

	t.Setenv(ProductionEnvVar, "0")
	require.NoError(t, gvisor.launchable())
	require.NoError(t, gvisor.containerised())
	require.ErrorIs(t, runc.launchable(), ErrRuntimePinned)
	require.ErrorIs(t, runc.containerised(), ErrRuntimePinned)
	require.ErrorIs(t, dev.launchable(), ErrInsecureDev)
	require.ErrorIs(t, runc.admitsCodeMode(true), ErrProgramConfinement)
	require.NoError(t, gvisor.admitsCodeMode(false))
}

// Only the admission module makes a runtime other than the gVisor zero value,
// and only it reads the production marker. See SECURITY.md "Runtime admission".
func TestOnlyRuntimeAdmissionDecidesTheRuntime(t *testing.T) {
	const owner = "runtime_admission.go"
	fset := token.NewFileSet()
	for _, path := range moduleGoFiles(t) {
		if strings.HasSuffix(path, "_test.go") || path == owner {
			continue
		}
		src, err := os.ReadFile(path)
		require.NoError(t, err)
		text := string(src)
		for _, forbidden := range []string{"runtimeHostKernel", "runtimeUnisolated", "runtimeKind", "inProduction(", "LookupEnv(ProductionEnvVar", "Getenv(ProductionEnvVar"} {
			require.NotContains(t, text, forbidden, "%s decides the runtime outside %s", path, owner)
		}
		file, err := parser.ParseFile(fset, path, src, 0)
		require.NoError(t, err)
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			name := ""
			switch typ := lit.Type.(type) {
			case *ast.Ident:
				name = typ.Name
			case *ast.SelectorExpr:
				name = typ.Sel.Name
			}
			if name == "AdmittedRuntime" {
				require.Empty(t, lit.Elts, "%s builds an AdmittedRuntime with fields", fset.Position(lit.Pos()))
			}
			return true
		})
	}
}
