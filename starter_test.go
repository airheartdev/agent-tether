package agenttether

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/airheartdev/agent-tether/internal/testbin"
	"github.com/stretchr/testify/require"
)

func TestDockerStarterRejectsInvalidAndInsecureDev(t *testing.T) {
	digest := "sha256:" + strings.Repeat("c", 64)
	bad := Isolation{
		Runtime:  insecureDevForTest,
		Image:    digest,
		Lease:    time.Second,
		Grace:    time.Second,
		Deadline: time.Now().Add(time.Minute),
	}
	_, err := (Docker{}).Start(t.Context(), bad)
	require.ErrorIs(t, err, ErrConfig)
}

func TestDockerEventDrivenStartupAndBoundedReconciliation(t *testing.T) {
	digest := "sha256:" + strings.Repeat("6", 64)

	buildFakeDocker := func(t *testing.T, mode, countFile, eventsFile string) string {
		t.Helper()
		dir := t.TempDir()
		useFakeDockerSocket(t)
		bin := filepath.Join(dir, "docker")
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		src := fmt.Sprintf(`package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {`+fakeDockerSkipGlobalFlags+`
	mode := %q
	digest := %q
	countFile := %q
	eventsFile := %q
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	switch os.Args[1] {
	case "version", "image":
		// Native Docker platform for the G7 emulation refusal in Docker.Start.
		fmt.Println("linux/amd64")
	case "events":
		_ = os.WriteFile(eventsFile, []byte(strings.Join(os.Args[2:], " ")), 0600)
		switch mode {
		case "start":
			fmt.Println("start")
		case "die":
			fmt.Println("die")
		}
		time.Sleep(30 * time.Second)
	case "run":
		if mode == "start" {
			buf := make([]byte, 1)
			_, _ = os.Stdin.Read(buf)
			return
		}
		time.Sleep(30 * time.Second)
	case "inspect":
		f, _ := os.OpenFile(countFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if f != nil {
			_, _ = f.WriteString("1\n")
			_ = f.Close()
		}
		if mode == "start" {
			if _, err := os.Stat(eventsFile); err == nil {
				fmt.Println("true runc " + digest)
				return
			}
		}
		os.Exit(1)
	case "rm":
		os.Exit(0)
	}
}
`, mode, digest, countFile, eventsFile)
		testbin.BuildSource(t, bin, src)
		return dir
	}

	t.Run("event-driven-start", func(t *testing.T) {
		countFile := filepath.Join(t.TempDir(), "inspect.log")
		eventsFile := filepath.Join(t.TempDir(), "events.log")
		binDir := buildFakeDocker(t, "start", countFile, eventsFile)
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		inst, err := (Docker{RequireRuntime: RuntimeRunc}).Start(t.Context(), Isolation{
			Runtime:  runcForTest,
			Image:    digest,
			Lease:    5 * time.Second,
			Grace:    200 * time.Millisecond,
			Deadline: time.Now().Add(time.Minute),
		})
		require.NoError(t, err)
		require.NoError(t, inst.Close())

		evArgs, err := os.ReadFile(eventsFile)
		require.NoError(t, err, "Docker.Start must subscribe to docker events")
		fields := strings.Fields(string(evArgs))
		var sinceVal string
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "--since" {
				sinceVal = fields[i+1]
				break
			}
		}
		require.NotEmpty(t, sinceVal, "Docker.Start must pass --since")
		_, err = parseDockerEngineTimestamp(sinceVal)
		require.NoError(t, err, "Docker.Start --since must be Docker Unix seconds.nanoseconds, got %q", sinceVal)
		raw, _ := os.ReadFile(countFile)
		calls := len(strings.Fields(string(raw)))
		require.GreaterOrEqual(t, calls, 1)
		require.LessOrEqual(t, calls, 2, "event-driven Docker.Start must perform bounded inspect verification (got %d)", calls)
	})

	t.Run("no-recurring-inspect-polling-while-stalled", func(t *testing.T) {
		countFile := filepath.Join(t.TempDir(), "inspect.log")
		eventsFile := filepath.Join(t.TempDir(), "events.log")
		binDir := buildFakeDocker(t, "stall", countFile, eventsFile)
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		ctx, cancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
		defer cancel()
		_, err := (Docker{RequireRuntime: RuntimeRunc}).Start(ctx, Isolation{
			Runtime:  runcForTest,
			Image:    digest,
			Lease:    5 * time.Second,
			Grace:    200 * time.Millisecond,
			Deadline: time.Now().Add(time.Minute),
		})
		require.Error(t, err)

		raw, _ := os.ReadFile(countFile)
		calls := len(strings.Fields(string(raw)))
		require.LessOrEqual(t, calls, 2, "Docker.Start must not poll docker inspect in a recurring loop (got %d calls)", calls)
	})

	t.Run("fails-immediately-on-die-event", func(t *testing.T) {
		countFile := filepath.Join(t.TempDir(), "inspect.log")
		eventsFile := filepath.Join(t.TempDir(), "events.log")
		binDir := buildFakeDocker(t, "die", countFile, eventsFile)
		t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

		start := time.Now()
		_, err := (Docker{RequireRuntime: RuntimeRunc}).Start(t.Context(), Isolation{
			Runtime:  runcForTest,
			Image:    digest,
			Lease:    5 * time.Second,
			Grace:    200 * time.Millisecond,
			Deadline: time.Now().Add(time.Minute),
		})
		require.ErrorIs(t, err, ErrSandbox)
		require.Less(t, time.Since(start), 2*time.Second)
	})
}

func TestDelayedStartupWithMissedEventRecoversBeforeLeaseExpiry(t *testing.T) {
	digest := "sha256:" + strings.Repeat("7", 64)

	// Fake CLI that never emits a start event (simulating a missed event) and only
	// reports the container as running after 800ms (past the first two reconcile checks).
	dir := t.TempDir()
	useFakeDockerSocket(t)
	bin := filepath.Join(dir, "docker")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	readyFile := filepath.Join(dir, "running.flag")
	exitFile := filepath.Join(dir, "exited.flag")
	src := fmt.Sprintf(`package main

import (
	"fmt"
	"os"
	"time"
)

func main() {`+fakeDockerSkipGlobalFlags+`
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	readyFile := %q
	exitFile := %q
	switch os.Args[1] {
	case "version", "image":
		// Native Docker platform for the G7 emulation refusal in Docker.Start.
		fmt.Println("linux/amd64")
	case "events":
		// Simulate missed start event: stay open without emitting start, emit die on exit.
		for i := 0; i < 3000; i++ {
			if _, err := os.Stat(exitFile); err == nil {
				fmt.Println(`+"`"+`{"Action":"die","Actor":{"Attributes":{"exitCode":"0"}}}`+"`"+`)
				time.Sleep(30 * time.Second)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	case "run":
		// Delayed startup: container becomes running only after 800ms.
		time.Sleep(800 * time.Millisecond)
		_ = os.WriteFile(readyFile, []byte("ok"), 0o600)
		buf := make([]byte, 1)
		_, _ = os.Stdin.Read(buf)
		_ = os.WriteFile(exitFile, []byte("1"), 0o600)
	case "inspect":
		if _, err := os.Stat(readyFile); err == nil {
			fmt.Printf("true %%s %%s\n", os.Getenv("FAKE_RUNTIME"), os.Getenv("FAKE_IMAGE"))
			return
		}
		os.Exit(1)
	case "rm":
		_ = os.WriteFile(exitFile, []byte("1"), 0o600)
		os.Exit(0)
	}
}
`, readyFile, exitFile)
	testbin.BuildSource(t, bin, src)

	t.Setenv("FAKE_IMAGE", digest)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	for _, tc := range []struct {
		name        string
		fakeRuntime string
		starter     Starter
	}{
		{name: "docker", fakeRuntime: "runc", starter: Docker{RequireRuntime: RuntimeRunc}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(readyFile)
			_ = os.Remove(exitFile)
			t.Setenv("FAKE_RUNTIME", tc.fakeRuntime)
			ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
			defer cancel()
			inst, err := tc.starter.Start(ctx, Isolation{
				Runtime:  runcForTest,
				Image:    digest,
				Lease:    10 * time.Second,
				Grace:    200 * time.Millisecond,
				Deadline: time.Now().Add(time.Minute),
			})
			require.NoError(t, err, "%s must recover delayed startup when start event is missed", tc.name)
			require.NoError(t, inst.Close())
		})
	}
}

func TestAllStarterAdaptersMatchCentralizedIsolationSpec(t *testing.T) {
	digest := "sha256:" + strings.Repeat("e", 64)
	valid := Isolation{
		Runtime:  runcForTest,
		Image:    digest,
		Lease:    5 * time.Second,
		Grace:    time.Second,
		Deadline: time.Now().Add(time.Minute),
	}

	// 1. Validation parity across all production starters.
	invalidCases := map[string]Isolation{
		"insecure-dev":     {Runtime: insecureDevForTest, Image: digest, Lease: time.Second, Grace: time.Second, Deadline: valid.Deadline},
		"runc-no-opt-out":  {Runtime: runcForTest, Image: digest, Lease: time.Second, Grace: time.Second, Deadline: valid.Deadline},
		"unpinned-image":   {Runtime: runscForTest, Image: "alpine:latest", Lease: time.Second, Grace: time.Second, Deadline: valid.Deadline},
		"lease-too-short":  {Runtime: runscForTest, Image: digest, Lease: 0, Grace: time.Millisecond, Deadline: valid.Deadline},
		"lease-too-long":   {Runtime: runscForTest, Image: digest, Lease: 5*time.Minute + time.Millisecond, Grace: time.Second, Deadline: valid.Deadline},
		"grace-too-short":  {Runtime: runscForTest, Image: digest, Lease: time.Second, Grace: 0, Deadline: valid.Deadline},
		"grace-over-lease": {Runtime: runscForTest, Image: digest, Lease: time.Second, Grace: 2 * time.Second, Deadline: valid.Deadline},
		"expired-deadline": {Runtime: runscForTest, Image: digest, Lease: time.Second, Grace: time.Second, Deadline: time.Now().Add(-time.Second)},
	}
	starters := map[string]Starter{
		"docker": Docker{},
	}
	for sName, starter := range starters {
		for cName, iso := range invalidCases {
			t.Run(sName+"/"+cName, func(t *testing.T) {
				_, err := starter.Start(t.Context(), iso)
				require.ErrorIs(t, err, ErrConfig)
			})
		}
	}

	// 2. Adapters must derive validation and confinement flags from the centralized spec
	// in starter.go rather than duplicating literals in docker.go.
	dockerSrc, err := os.ReadFile("docker.go")
	require.NoError(t, err)
	require.NotContains(t, string(dockerSrc), "--pids-limit=", "docker.go must derive confinement flags from centralized spec")
	require.NotContains(t, string(dockerSrc), "--memory=", "docker.go must derive confinement flags from centralized spec")
	require.NotContains(t, string(dockerSrc), "5*time.Minute", "docker.go must use centralized validateIsolation")

	devSrc, err := os.ReadFile("dev_mode.go")
	require.NoError(t, err)
	require.NotContains(t, string(devSrc), "5*time.Minute", "dev_mode.go must use centralized isolation bounds validation")

	// 3. Confinement flags for both runtimes.
	for _, rt := range []string{"runc", "runsc"} {
		t.Run("confinement-spec/"+rt, func(t *testing.T) {
			s := Isolation{
				Runtime:  runtimeForTest(rt),
				Image:    digest,
				Lease:    2 * time.Second,
				Grace:    time.Second,
				Deadline: time.UnixMilli(9000),
			}
			dockerSpec := buildConfinementSpec(s, "box-1", rt, true)

			dockerCmd := workerCommand(t.Context(), s, "box-1", "/seccomp.json")
			require.Equal(t, append([]string{"docker"}, dockerSpec.cliRunArgs("/seccomp.json")...), dockerCmd.Args)
		})
	}
}

func TestFailedStartupPreservesContainerRemovalErrorsAcrossAdapters(t *testing.T) {
	digest := "sha256:" + strings.Repeat("d", 64)
	iso := Isolation{
		Runtime:  runcForTest,
		Image:    digest,
		Lease:    1500 * time.Millisecond,
		Grace:    120 * time.Millisecond,
		Deadline: time.Now().Add(time.Minute),
	}

	// Build a fake Docker CLI binary:
	// - events emits start immediately
	// - run ignores stdin EOF and sleeps so Close must kill it and invoke rm --force
	// - inspect returns a mismatched image so startup fails with ErrSandbox
	// - rm fails with exit 1 and a diagnostic message
	dir := t.TempDir()
	useFakeDockerSocket(t)
	bin := filepath.Join(dir, "docker")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	src := `package main

import (
	"fmt"
	"os"
	"time"
)

func main() {` + fakeDockerSkipGlobalFlags + `
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	switch os.Args[1] {
	case "version", "image":
		// Native Docker platform for the G7 emulation refusal in Docker.Start.
		fmt.Println("linux/amd64")
	case "events":
		fmt.Println("start")
		time.Sleep(30 * time.Second)
	case "run":
		// Stay alive past grace so Close must kill and run rm --force.
		time.Sleep(30 * time.Second)
	case "inspect":
		// Return mismatched image so startup fails after container launch.
		fmt.Printf("true %s sha256:0000000000000000000000000000000000000000000000000000000000000000\n", os.Getenv("FAKE_RUNTIME"))
	case "rm":
		fmt.Fprintln(os.Stderr, "daemon refused container removal")
		os.Exit(1)
	}
}
`
	testbin.BuildSource(t, bin, src)

	t.Setenv("FAKE_IMAGE", digest)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	t.Run("docker-cli-joins-rm-error-on-startup-mismatch", func(t *testing.T) {
		t.Setenv("FAKE_RUNTIME", "runc")
		_, err := (Docker{RequireRuntime: RuntimeRunc}).Start(t.Context(), iso)
		require.ErrorIs(t, err, ErrSandbox)
		require.ErrorContains(t, err, "remove docker container")
		require.ErrorContains(t, err, "daemon refused container removal")
	})
}

func TestContainerRemovalRequiresConfirmedAbsenceOrCompletedPendingRemoval(t *testing.T) {
	t.Run("cli-docker-rejects-arbitrary-diagnostics-and-verifies-pending-removal", func(t *testing.T) {
		dir := t.TempDir()
		useFakeDockerSocket(t)
		bin := filepath.Join(dir, "docker")
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		countFile := filepath.Join(dir, "rm-count")
		src := fmt.Sprintf(`package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func main() {`+fakeDockerSkipGlobalFlags+`
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	mode := os.Getenv("RM_MODE")
	if os.Args[1] == "inspect" {
		fmt.Println("false false 0")
		return
	}
	if os.Args[1] != "rm" {
		os.Exit(1)
	}
	count := 1
	if b, err := os.ReadFile(%q); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			count = n + 1
		}
	}
	_ = os.WriteFile(%q, []byte(strconv.Itoa(count)), 0o600)
	name := os.Args[len(os.Args)-1]
	switch mode {
	case "arbitrary-not-found":
		fmt.Fprintln(os.Stderr, "runtime binary not found in PATH")
		os.Exit(1)
	case "arbitrary-in-progress":
		fmt.Fprintln(os.Stderr, "container stop already in progress")
		os.Exit(1)
	case "confirmed-no-such":
		fmt.Fprintf(os.Stderr, "Error response from daemon: No such container: %%s\n", name)
		os.Exit(1)
	case "confirmed-container-not-found":
		fmt.Fprintf(os.Stderr, "container %%q not found\n", name)
		os.Exit(1)
	case "pending-then-gone":
		if count == 1 {
			fmt.Fprintf(os.Stderr, "Error response from daemon: removal of container %%s is already in progress\n", name)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Error response from daemon: No such container: %%s\n", name)
		os.Exit(1)
	case "pending-stuck":
		fmt.Fprintf(os.Stderr, "Error response from daemon: removal of container %%s is already in progress\n", name)
		os.Exit(1)
	default:
		os.Exit(1)
	}
}
`, countFile, countFile)
		testbin.BuildSource(t, bin, src)
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

		runDockerClose := func(mode string, grace time.Duration) error {
			_ = os.Remove(countFile)
			t.Setenv("RM_MODE", mode)
			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			defer inR.Close()
			defer outW.Close()
			done := make(chan struct{})
			close(done)
			inst := &dockerInstance{
				name:    "tether-rm-test",
				stdin:   inW,
				stdout:  outR,
				grace:   grace,
				done:    done,
				waitErr: fmt.Errorf("exit status 1"),
			}
			return inst.Close()
		}

		// Arbitrary diagnostics must fail immediately for Docker without retrying as pending removal.
		for _, mode := range []string{"arbitrary-not-found", "arbitrary-in-progress"} {
			arbErr := runDockerClose(mode, 5*time.Second)
			require.ErrorContains(t, arbErr, "remove docker container", mode)
			require.NotErrorIs(t, arbErr, context.DeadlineExceeded, mode)
			cntRaw, err := os.ReadFile(countFile)
			require.NoError(t, err, mode)
			require.Equal(t, "1", strings.TrimSpace(string(cntRaw)), mode)
		}

		// Confirmed container absence succeeds without a remove error.
		dErr := runDockerClose("confirmed-no-such", 5*time.Second)
		require.NotContains(t, dErr.Error(), "remove docker container")
		dErr = runDockerClose("confirmed-container-not-found", 5*time.Second)
		require.NotContains(t, dErr.Error(), "remove docker container")

		// Pending removal must retry until absence is confirmed.
		dErr = runDockerClose("pending-then-gone", 5*time.Second)
		require.NotContains(t, dErr.Error(), "remove docker container")
		cntRaw, err := os.ReadFile(countFile)
		require.NoError(t, err)
		require.Equal(t, "2", strings.TrimSpace(string(cntRaw)))

		// Stuck pending removal must fail after grace expires.
		stuckErr := runDockerClose("pending-stuck", 500*time.Millisecond)
		require.ErrorContains(t, stuckErr, "remove docker container")
		require.ErrorIs(t, stuckErr, context.DeadlineExceeded)
	})
}

func TestWaitForStartEventOneShotReconciliationNoRecurringPolling(t *testing.T) {
	t.Run("healthy-subscription-does-at-most-one-reconcile-over-long-wait", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 1800*time.Millisecond)
		defer cancel()

		evReady := make(chan error, 1)
		procDone := make(chan struct{})
		var calls atomic.Int32

		err := waitForStartEvent(ctx, evReady, procDone, func(context.Context) (bool, bool, error) {
			calls.Add(1)
			return false, false, nil
		})
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.EqualValues(t, 1, calls.Load(), "healthy event subscription must perform at most one bounded reconcile check, not recurring polling")
	})

	t.Run("slow-healthy-start-event-after-one-shot-reconcile-succeeds-without-polling", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2200*time.Millisecond)
		defer cancel()

		evReady := make(chan error, 1)
		procDone := make(chan struct{})
		var calls atomic.Int32
		var running atomic.Bool

		go func() {
			time.Sleep(1350 * time.Millisecond)
			running.Store(true)
			evReady <- nil
		}()

		err := waitForStartEvent(ctx, evReady, procDone, func(context.Context) (bool, bool, error) {
			calls.Add(1)
			return running.Load(), true, nil
		})
		require.NoError(t, err)
		// 1 one-shot reconcile (before running) + 1 post-start-event verification.
		require.EqualValues(t, 2, calls.Load(), "expected 1 one-shot reconcile plus 1 post-event verify")
	})

	t.Run("closed-event-stream-fails-closed-after-bounded-one-shot-reconcile", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()

		evReady := make(chan error, 1)
		procDone := make(chan struct{})
		var calls atomic.Int32
		evReady <- io.EOF

		start := time.Now()
		err := waitForStartEvent(ctx, evReady, procDone, func(context.Context) (bool, bool, error) {
			calls.Add(1)
			return false, false, nil
		})
		require.ErrorIs(t, err, ErrSandbox)
		require.Less(t, time.Since(start), 2500*time.Millisecond, "closed event stream must fail after one-shot reconcile instead of waiting out the full lease")
		require.LessOrEqual(t, calls.Load(), int32(2))
	})

	t.Run("closed-event-stream-after-one-shot-reconcile-fails-closed-immediately", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		evReady := make(chan error, 1)
		procDone := make(chan struct{})
		var calls atomic.Int32

		go func() {
			// Close stream right after the 1.5s one-shot reconcile has run.
			time.Sleep(1650 * time.Millisecond)
			evReady <- io.EOF
		}()

		start := time.Now()
		err := waitForStartEvent(ctx, evReady, procDone, func(context.Context) (bool, bool, error) {
			calls.Add(1)
			return false, false, nil
		})
		require.ErrorIs(t, err, ErrSandbox)
		require.Less(t, time.Since(start), 2300*time.Millisecond, "closed stream after one-shot reconcile must fail closed immediately")
		require.EqualValues(t, 2, calls.Load())
	})
}

func TestEventSubscriptionFailureFailsClosedAcrossStarters(t *testing.T) {
	digest := "sha256:" + strings.Repeat("5", 64)

	dir := t.TempDir()
	useFakeDockerSocket(t)
	bin := filepath.Join(dir, "docker")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	rmMarker := filepath.Join(dir, "rm-invoked")
	src := fmt.Sprintf(`package main
import (
	"fmt"
	"os"
	"time"
)
func main() {`+fakeDockerSkipGlobalFlags+`
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	switch os.Args[1] {
	case "version", "image":
		// Native Docker platform for the G7 emulation refusal in Docker.Start.
		fmt.Println("linux/amd64")
	case "events":
		// Delay past the old 75ms settle window, then fail.
		time.Sleep(200 * time.Millisecond)
		os.Exit(1)
	case "run":
		// Stall so startup must fail closed from the broken event stream and clean up.
		time.Sleep(30 * time.Second)
	case "rm":
		_ = os.WriteFile(%q, []byte("removed"), 0o600)
		os.Exit(0)
	default:
		os.Exit(1)
	}
}
`, rmMarker)
	testbin.BuildSource(t, bin, src)

	t.Setenv("FAKE_IMAGE", digest)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	iso := Isolation{
		Runtime:  runcForTest,
		Image:    digest,
		Lease:    10 * time.Second,
		Grace:    200 * time.Millisecond,
		Deadline: time.Now().Add(time.Minute),
	}

	for _, tc := range []struct {
		name    string
		starter Starter
	}{
		{name: "docker", starter: Docker{RequireRuntime: RuntimeRunc}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(rmMarker)
			start := time.Now()
			_, err := tc.starter.Start(t.Context(), iso)
			require.ErrorIs(t, err, ErrSandbox)
			require.Less(t, time.Since(start), 3*time.Second, "%s must fail closed promptly instead of waiting out the 10s lease when events exits", tc.name)
			_, statErr := os.Stat(rmMarker)
			require.NoError(t, statErr, "%s must clean up container when event subscription fails", tc.name)
		})
	}
}

func TestDelayedSubscriptionBeyondReconciliation(t *testing.T) {
	digest := "sha256:" + strings.Repeat("4", 64)

	t.Run("docker-replay-recovers-when-subscription-delayed-beyond-reconciliation-with-clock-skew", func(t *testing.T) {
		dir := t.TempDir()
		useFakeDockerSocket(t)
		bin := filepath.Join(dir, "docker")
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		readyFile := filepath.Join(dir, "running.ts")
		countFile := filepath.Join(dir, "inspect.log")
		src := fmt.Sprintf(`package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func parseUnixTS(raw string) (time.Time, error) {
	secPart, fracPart, hasDot := strings.Cut(raw, ".")
	if secPart == "" {
		return time.Time{}, fmt.Errorf("bad sec: %%q", raw)
	}
	for i := 0; i < len(secPart); i++ {
		if secPart[i] < '0' || secPart[i] > '9' {
			return time.Time{}, fmt.Errorf("bad sec: %%q", raw)
		}
	}
	sec, err := strconv.ParseInt(secPart, 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	if !hasDot {
		return time.Unix(sec, 0).UTC(), nil
	}
	if fracPart == "" || len(fracPart) > 9 {
		return time.Time{}, fmt.Errorf("bad nsec: %%q", raw)
	}
	for i := 0; i < len(fracPart); i++ {
		if fracPart[i] < '0' || fracPart[i] > '9' {
			return time.Time{}, fmt.Errorf("bad nsec: %%q", raw)
		}
	}
	nsec, err := strconv.ParseInt(fracPart+strings.Repeat("0", 9-len(fracPart)), 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(sec, nsec).UTC(), nil
}

func main() {`+fakeDockerSkipGlobalFlags+`
	if len(os.Args) < 2 {
		os.Exit(1)
	}
	readyFile := %q
	countFile := %q
	switch os.Args[1] {
	case "version", "image":
		// Native Docker platform for the G7 emulation refusal in Docker.Start.
		fmt.Println("linux/amd64")
	case "events":
		var sinceRaw string
		for i := 2; i < len(os.Args); i++ {
			if os.Args[i] == "--since" && i+1 < len(os.Args) {
				sinceRaw = os.Args[i+1]
			}
		}
		// Delayed subscription beyond the 1.5s reconciliation check and beyond the
		// 1.7s container start. Replay "start" only when --since is a valid Docker
		// Unix seconds.nanoseconds timestamp covering the daemon's event timestamp
		// (including 15s of daemon-behind-host clock skew).
		time.Sleep(2100 * time.Millisecond)
		sinceTime, err1 := parseUnixTS(sinceRaw)
		rawTS, err2 := os.ReadFile(readyFile)
		startTime, err3 := parseUnixTS(strings.TrimSpace(string(rawTS)))
		if err1 == nil && err2 == nil && err3 == nil && !sinceTime.After(startTime) {
			fmt.Println("start")
		}
		time.Sleep(30 * time.Second)
	case "run":
		time.Sleep(1700 * time.Millisecond)
		// Simulate a VM/remote Docker daemon whose clock lags the host by 15s.
		daemonStart := time.Now().UTC().Add(-15 * time.Second)
		_ = os.WriteFile(readyFile, []byte(fmt.Sprintf("%%d.%%09d", daemonStart.Unix(), daemonStart.Nanosecond())), 0o600)
		buf := make([]byte, 1)
		_, _ = os.Stdin.Read(buf)
	case "inspect":
		f, _ := os.OpenFile(countFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if f != nil {
			_, _ = f.WriteString("1\n")
			_ = f.Close()
		}
		if _, err := os.Stat(readyFile); err == nil {
			fmt.Printf("true runc %%s\n", os.Getenv("FAKE_IMAGE"))
			return
		}
		os.Exit(1)
	case "rm":
		os.Exit(0)
	}
}
`, readyFile, countFile)
		testbin.BuildSource(t, bin, src)

		t.Setenv("FAKE_IMAGE", digest)
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		inst, err := (Docker{RequireRuntime: RuntimeRunc}).Start(ctx, Isolation{
			Runtime:  runcForTest,
			Image:    digest,
			Lease:    10 * time.Second,
			Grace:    200 * time.Millisecond,
			Deadline: time.Now().Add(time.Minute),
		})
		require.NoError(t, err, "Docker must recover via --since replay when subscription is delayed beyond reconciliation")
		require.NoError(t, inst.Close())

		raw, _ := os.ReadFile(countFile)
		calls := len(strings.Fields(string(raw)))
		require.LessOrEqual(t, calls, 2, "Docker replay-backed startup must perform at most 1 reconcile plus 1 post-event verify (got %d)", calls)
	})
}
