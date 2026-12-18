// Command agent-tether runs one bounded attempt from a JSON input on stdin.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

type localAuthority struct{}

func (localAuthority) Check(ctx context.Context) error      { return context.Cause(ctx) }
func (localAuthority) CheckLease(ctx context.Context) error { return context.Cause(ctx) }

type callbacks struct{ endpoint, executable string }

var errEndpoint = errors.New("invalid host endpoint")
var errToolPath = errors.New("tool executable must have an absolute path")

type responseStatus int

func (s responseStatus) Error() string { return fmt.Sprintf("model endpoint returned HTTP %d", int(s)) }

func (c callbacks) validate(tools bool) error {
	u, err := url.Parse(c.endpoint)
	if err != nil || u.User != nil || u.Hostname() == "" || u.Fragment != "" || u.RawQuery != "" {
		return errEndpoint
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")) {
		return errEndpoint
	}
	if tools && !filepath.IsAbs(c.executable) {
		return errToolPath
	}
	return nil
}

func readJSON(r io.Reader, dst any) error {
	b, e := io.ReadAll(io.LimitReader(r, tether.MaxFrame+1))
	if e != nil {
		return fmt.Errorf("read JSON: %w", e)
	}
	return tether.StrictDecode(b, dst)
}

func (c callbacks) model(ctx context.Context, v tether.Conversation) (answer tether.Answer, fault tether.CallbackError) {
	b, err := json.Marshal(v)
	if err != nil {
		return answer, tether.CallbackError{Independent: err, NotSent: true}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(b))
	if err != nil {
		return answer, tether.CallbackError{Independent: err, NotSent: true}
	}
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil && (errors.Is(err, ctx.Err()) || errors.Is(err, context.Cause(ctx))) {
			return answer, tether.CallbackError{Interrupted: true}
		}
		return answer, tether.CallbackError{Independent: err}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return answer, tether.CallbackError{Independent: responseStatus(res.StatusCode)}
	}
	fault.Independent = readJSON(res.Body, &answer)
	if ctx.Err() != nil && (errors.Is(fault.Independent, ctx.Err()) || errors.Is(fault.Independent, context.Cause(ctx))) {
		fault = tether.CallbackError{Interrupted: true}
	}
	return
}

type boundedOutput struct{ data bytes.Buffer }

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > tether.MaxFrame-b.data.Len() {
		return 0, tether.ErrSize
	}
	return b.data.Write(p)
}

func (c callbacks) tool(ctx context.Context, k tether.Call) (result tether.ToolResult, fault tether.CallbackError) {
	b, err := json.Marshal(k)
	if err != nil {
		return result, tether.CallbackError{Independent: err, NotSent: true}
	}
	cmd := exec.CommandContext(ctx, c.executable)
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(b)
	var out boundedOutput
	cmd.Stdout = &out
	if err = cmd.Run(); err != nil {
		if ctx.Err() != nil && (errors.Is(err, ctx.Err()) || cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == -1) {
			return result, tether.CallbackError{Interrupted: true}
		}
		return result, tether.CallbackError{Independent: fmt.Errorf("execute tool %s: %w", k.Name, err)}
	}
	fault.Independent = tether.StrictDecode(out.data.Bytes(), &result)
	return
}

func execute(ctx context.Context, args []string, input io.Reader, output io.Writer) error {
	flags := flag.NewFlagSet("agent-tether", flag.ContinueOnError)
	var c callbacks
	flags.StringVar(&c.endpoint, "endpoint", "", "The model endpoint receives a JSON conversation.")
	flags.StringVar(&c.executable, "tool", "", "The absolute executable receives a JSON call on stdin.")
	profile := flags.String("profile", "", "Select claude or codex.")
	image := flags.String("image", "", "Supply an immutable local Docker image ID.")
	runtime := flags.String("runtime", "runc", "Select runc or runsc.")
	timeout := flags.Duration("timeout", 2*time.Minute, "Limit the complete attempt.")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *timeout <= 0 {
		return tether.ErrConfig
	}
	var in tether.Input
	if err := readJSON(input, &in); err != nil {
		return err
	}
	if err := c.validate(len(in.Tools) > 0); err != nil {
		return err
	}
	p, err := tether.Builtin(*profile, *runtime, in.Model, tether.Config{Image: *image, Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	h := tether.Host{Profile: p, Authority: localAuthority{}, Model: c.model, Tool: c.tool}
	r, err := h.Run(ctx, in)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(r)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := execute(ctx, os.Args[1:], os.Stdin, os.Stdout)
	stop()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintf(os.Stderr, "Attempt failed (%T). Check the configuration and callback logs.\n", err)
		os.Exit(1)
	}
}
