package agenttether

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// Freeze the agent while it waits for a synthetic model reply.
// The worker's own timers and stdin handler cannot enforce the lease here.
func TestIndependentWatchdog(t *testing.T) {
	image := os.Getenv("TETHER_TEST_IMAGE")
	if image == "" {
		t.Skip("Build the isolated worker image and set TETHER_TEST_IMAGE to its image ID.")
	}
	require.Regexp(t, pinnedImage, image)
	cfg := Config{Image: image, Heartbeat: 500 * time.Millisecond, Lease: 5 * time.Second, Grace: time.Second}
	for _, mode := range []string{"lost heartbeat", "host EOF", "host cancellation", "replayed heartbeat"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			name := "tether-watchdog-" + uuid.NewString()
			cmd := testWorker(t, ctx, cfg, name, time.Now().Add(time.Minute))
			input, err := workerInput(cmd, cfg.Grace)
			require.NoError(t, err)
			defer input.Close()
			output, err := cmd.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, cmd.Start())
			ready := make(chan Event, 1)
			readerDone := make(chan struct{})
			go func() {
				defer close(readerDone)
				dec := json.NewDecoder(output)
				for {
					var msg Event
					if err := dec.Decode(&msg); err != nil || msg.Kind != "ack" {
						ready <- msg
						return
					}
				}
			}()
			defer func() {
				if cmd.ProcessState == nil {
					cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
					defer stop()
					_ = exec.CommandContext(cleanup, "docker", "rm", "--force", name).Run()
					cancel()
					_ = output.Close()
					<-readerDone
					_ = cmd.Wait()
				}
			}()

			host := pipe{stdin: input}
			_, policy, err := LoadPolicy("claude")
			require.NoError(t, err)
			in := sample()
			in.Model = "claude-sonnet-4-6"
			in.MaxTokens = 8192
			require.NoError(t, host.send(Start{Kind: "start", Protocol: ProtocolVersion, Profile: "claude", Policy: policy, Runtime: testRuntime(), Memory: DefaultMemory, Input: in, LeaseMillis: cfg.Lease.Milliseconds()}))
			id := 0
			beat := func() {
				id++
				require.NoError(t, host.send(Event{Kind: "heartbeat", ID: id}))
			}
			ticker := time.NewTicker(cfg.Heartbeat)
			defer ticker.Stop()
		startup:
			for {
				select {
				case msg := <-ready:
					<-readerDone
					require.Equal(t, "infer", msg.Kind)
					break startup
				case <-ticker.C:
					beat()
				case <-ctx.Done():
					t.Fatal("The agent did not request synthetic inference.")
				}
			}
			beat()
			// Match the exact worker executable within this container's PID
			// namespace. Verify that it stopped before simulating host loss.
			const freeze = `
for p in /proc/[0-9]*; do
  case "$(tr '\000' ' ' < "$p/cmdline" 2>/dev/null)" in
    "/agent-tether-runner run "*)
      kill -STOP "${p##*/}" || exit 2
      # Signal delivery is asynchronous across the runner's threads.
      attempts=100
      while [ "$attempts" -gt 0 ]; do
        grep -q '^State:[[:space:]]*T' "$p/status" && exit 0
        sleep 0.01
        attempts=$((attempts - 1))
      done
      exit 3 ;;
  esac
done
exit 4`
			require.NoError(t, exec.CommandContext(ctx, "docker", "exec", name, "/bin/sh", "-c", freeze).Run())
			if mode == "replayed heartbeat" {
				require.NoError(t, host.send(Event{Kind: "heartbeat", ID: id}))
				var exited *exec.ExitError
				require.ErrorAs(t, cmd.Wait(), &exited)
				require.Equal(t, 125, exited.ExitCode())
				require.NoError(t, ctx.Err())
				return
			}
			if mode == "host cancellation" {
				start := time.Now()
				cancel()
				require.ErrorIs(t, cmd.Wait(), context.Canceled)
				require.True(t, cmd.ProcessState.Success(), "The watchdog must exit before Docker is forcibly killed.")
				require.Less(t, time.Since(start), cfg.Grace)
				return
			}
			if mode == "host EOF" {
				require.NoError(t, input.Close())
				start := time.Now()
				require.NoError(t, cmd.Wait())
				require.Less(t, time.Since(start), cfg.Lease)
				return
			}
			// A valid renewal extends the independent lease even while the
			// child is frozen. Leave stdin open so EOF cannot end the test.
			time.Sleep(cfg.Lease / 2)
			beat()
			start := time.Now()
			err = cmd.Wait()
			var exited *exec.ExitError
			require.ErrorAs(t, err, &exited)
			require.Equal(t, 123, exited.ExitCode())
			require.NoError(t, ctx.Err())
			require.GreaterOrEqual(t, time.Since(start), cfg.Lease-100*time.Millisecond)
			require.Less(t, time.Since(start), 2*cfg.Lease)
		})
	}
}
