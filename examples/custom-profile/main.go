// Command custom-profile shows how an adopter runs its own agent CLI through
// agent-tether without forking the module.
//
// A profile whose CLI speaks a built-in wire format ("claude" or "codex")
// needs no Go at all: put its policy JSON in a directory and pass
// `-profiles <dir>` to `agent-tether` or `agent-tether serve`.
//
// A CLI with its own wire format needs a codec, and a codec is Go code, so the
// adopter builds a small main like this one. It registers the codec with
// Registry.RegisterCodec, loads the profile policies from a directory with
// Registry.RegisterDir, and runs the attempt through the ordinary Host, which
// keeps the pinned-image and gVisor checks.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	tether "github.com/airheartdev/agent-tether"
)

// promptWire is the codec name the example policy refers to in its "codec" field.
const promptWire = "prompt-wire"

// promptCodec checks and answers a minimal wire format: the CLI posts
// {"prompt": "<text>"} to the policy's path and reads back {"text": "<answer>"}.
type promptCodec struct {
	path   string
	prefix string
}

func newPromptCodec(spec tether.CodecSpec) (tether.Codec, error) {
	if spec.Policy.Path == "" {
		return nil, fmt.Errorf("prompt-wire codec for %s needs a policy path: %w", spec.Policy.ID, tether.ErrConfig)
	}
	return promptCodec{path: spec.Policy.Path, prefix: spec.Policy.Prefix}, nil
}

// Verify accepts a request only when it is the next expected one: the policy's
// route, no query, and exactly the prompt the host supplied. Anything else is
// refused, so the sandboxed CLI cannot send the model text the host did not.
func (c promptCodec) Verify(route, query string, body json.RawMessage, expected tether.Conversation) error {
	if route != c.path || (query != "" && query != "none") {
		return tether.ErrAuxiliary
	}
	var request struct {
		Prompt string `json:"prompt"`
	}
	if err := tether.StrictDecode(body, &request); err != nil {
		return tether.ErrRequest
	}
	if len(expected.Input.Parts) != 1 || request.Prompt != expected.Input.Parts[0] {
		return tether.ErrRequest
	}
	return nil
}

// Encode renders the host model's answer in the CLI's response format.
func (c promptCodec) Encode(a tether.Answer) (json.RawMessage, error) {
	if a.Call != nil {
		return nil, fmt.Errorf("prompt-wire has no tool calls: %w", tether.ErrConfig)
	}
	body, err := json.Marshal(struct {
		Text string `json:"text"`
	}{a.Text})
	if err != nil {
		return nil, err
	}
	// The host carries every response body as a JSON string of the CLI's bytes.
	return json.Marshal(string(body))
}

func (c promptCodec) ToolName(canonical string) string { return c.prefix + canonical }

// newRegistry returns the built-in profiles and codecs plus the adopter's
// codec and every profile policy (*.json) in dir.
func newRegistry(dir string) (*tether.Registry, error) {
	reg := tether.NewRegistry()
	if err := reg.RegisterCodec(promptWire, newPromptCodec); err != nil {
		return nil, fmt.Errorf("register %s codec: %w", promptWire, err)
	}
	if err := reg.RegisterDir(dir); err != nil {
		return nil, fmt.Errorf("load profiles from %s: %w", dir, err)
	}
	return reg, nil
}

// liveAuthority grants authority for as long as the run's context is live. A
// real adopter checks its own revocation source here.
type liveAuthority struct{}

func (liveAuthority) Check(ctx context.Context) error      { return ctx.Err() }
func (liveAuthority) CheckLease(ctx context.Context) error { return ctx.Err() }

// echoModel stands in for the adopter's model call.
func echoModel(_ context.Context, c tether.Conversation) (tether.Answer, tether.CallbackError) {
	if len(c.Input.Parts) == 0 {
		return tether.Answer{}, tether.CallbackError{}
	}
	return tether.Answer{Text: "echo: " + c.Input.Parts[0]}, tether.CallbackError{}
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("custom-profile", flag.ContinueOnError)
	dir := flags.String("profiles", "", "Directory of profile policy files (*.json).")
	id := flags.String("profile", "prompt-agent", "Profile to run.")
	image := flags.String("image", "", "Immutable local image ID (sha256:...) that pins this profile's policy and CLI.")
	model := flags.String("model", "example-model", "Model label the attempt is pinned to.")
	prompt := flags.String("prompt", "hello", "Prompt for the single turn.")
	timeout := flags.Duration("timeout", 2*time.Minute, "Deadline of the run.")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" || *image == "" {
		return errors.New("custom-profile: -profiles and -image are required")
	}
	reg, err := newRegistry(*dir)
	if err != nil {
		return err
	}
	// The zero runtime is the production default, gVisor (runsc).
	profile, err := reg.Profile(*id, tether.AdmittedRuntime{}, *model, tether.Config{
		Image:     *image,
		Heartbeat: time.Second,
		Lease:     2 * time.Minute,
		Grace:     5 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("resolve profile %s: %w", *id, err)
	}
	// Host.Run needs a deadline.
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	result, err := tether.Host{Profile: profile, Authority: liveAuthority{}, Model: echoModel}.Run(ctx, tether.Input{
		Instructions: "Answer briefly.",
		Parts:        []string{*prompt},
		Model:        *model,
		MaxTokens:    256,
		MaxTurns:     1,
	})
	if err != nil {
		return fmt.Errorf("run profile %s: %w", *id, err)
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
