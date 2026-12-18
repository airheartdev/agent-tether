package agenttether

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed internal/isolation/seccomp.json
var filter []byte

type Docker struct{}

type dockerInstance struct {
	name    string
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	stdout  io.ReadCloser
	started time.Time
	grace   time.Duration
	done    chan struct{}
	waitErr error
	once    sync.Once
	err     error
}

func (d *dockerInstance) Name() string                { return d.name }
func (d *dockerInstance) Read(b []byte) (int, error)  { return d.stdout.Read(b) }
func (d *dockerInstance) Write(b []byte) (int, error) { return d.stdin.Write(b) }
func (d *dockerInstance) OOMKilled(ctx context.Context) (bool, int, error) {
	return confirmedOOM(ctx, d.name, d.started, d.grace)
}

func (d *dockerInstance) Close() error {
	d.once.Do(func() {
		_ = d.stdin.Close()
		_ = d.stdout.Close()
		select {
		case <-d.done:
		case <-time.After(d.grace):
			_ = d.cmd.Process.Kill()
			<-d.done
		}
		d.err = d.waitErr
		if d.err != nil {
			ctx, cancel := context.WithTimeout(context.Background(), d.grace)
			defer cancel()
			_ = exec.CommandContext(ctx, "docker", "rm", "--force", d.name).Run()
		}
	})
	return d.err
}

func (Docker) Start(ctx context.Context, s Isolation) (Instance, error) {
	if s.Runtime != "runc" && s.Runtime != "runsc" || !pinnedImage.MatchString(s.Image) || s.Lease < time.Millisecond || s.Lease > 5*time.Minute || s.Grace < time.Millisecond || s.Grace > s.Lease || time.Until(s.Deadline) < time.Millisecond {
		return nil, ErrConfig
	}
	dir, err := os.MkdirTemp("", "agent-tether-")
	if err != nil {
		return nil, fmt.Errorf("create filter directory: %w", err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "seccomp.json")
	if err = os.WriteFile(path, filter, 0600); err != nil {
		return nil, fmt.Errorf("write container profile: %w", err)
	}
	check, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read container profile: %w", err)
	}
	if sha256.Sum256(check) != sha256.Sum256(filter) {
		return nil, errors.New("container profile changed before launch")
	}
	name := "tether-" + uuid.NewString()
	cmd := workerCommand(ctx, s, name, path)
	stdin, err := workerInput(cmd, s.Grace)
	if err != nil {
		return nil, err
	}
	stdout, output, err := os.Pipe()
	if err != nil {
		stdin.Close()
		return nil, fmt.Errorf("open %s output: %w", name, err)
	}
	// Own the read end so Wait cannot truncate queued terminal frames.
	cmd.Stdout = output
	defer output.Close()
	d := &dockerInstance{done: make(chan struct{}), name: name, cmd: cmd, stdin: stdin, stdout: stdout, grace: s.Grace, started: time.Now()}
	if err = cmd.Start(); err != nil {
		stdin.Close()
		stdout.Close()
		return nil, fmt.Errorf("start %s: %w", name, err)
	}
	go func() { d.waitErr = cmd.Wait(); close(d.done) }()
	startup, cancel := context.WithTimeout(ctx, s.Lease)
	defer cancel()
	for {
		out, e := exec.CommandContext(startup, "docker", "inspect", "--format", "{{.State.Running}} {{.HostConfig.Runtime}} {{.Image}}", name).Output()
		if e == nil && strings.HasPrefix(string(out), "true ") {
			if strings.TrimSpace(string(out)) != "true "+s.Runtime+" "+s.Image {
				d.Close()
				return nil, fmt.Errorf("runtime or image mismatch on %s: %w", name, ErrSandbox)
			}
			return d, nil
		}
		select {
		case <-d.done:
			return nil, fmt.Errorf("container %s exited during startup: %w", name, errors.Join(ErrSandbox, d.Close()))
		case <-startup.Done():
			d.Close()
			return nil, fmt.Errorf("inspect instance %s: %w", name, errors.Join(startup.Err(), e))
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func workerCommand(ctx context.Context, s Isolation, name, policy string) *exec.Cmd {
	return exec.CommandContext(ctx, "docker", "run", "--rm", "--interactive", "--pull=never", "--name="+name, "--network=none", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777", "--runtime="+s.Runtime, "--cgroupns=private", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--security-opt=seccomp="+policy, "--pids-limit=128", "--memory=1g", "--memory-swap=1g", "--cpus=1", "--log-driver=none", "--user=1000:1000", "--entrypoint=/agent-tether-runner", s.Image, "guard", strconv.FormatInt(s.Deadline.UnixMilli(), 10), strconv.FormatInt(s.Lease.Milliseconds(), 10))
}
