package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image/png"
	"net"
	"strings"
	"testing"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

type stubInstance struct{ net.Conn }

func (stubInstance) Name() string                                 { return "conformance-attachment-fixture" }
func (stubInstance) OOMKilled(context.Context) (bool, int, error) { return false, 0, nil }

type stubStarter struct {
	t       *testing.T
	profile string
}

func (s stubStarter) Start(_ context.Context, _ tether.Isolation) (tether.Instance, error) {
	hostSide, runnerSide := net.Pipe()
	go func() {
		defer runnerSide.Close()
		dec := json.NewDecoder(runnerSide)
		var start tether.Start
		if err := dec.Decode(&start); err != nil {
			return
		}
		// Start frame must carry only reference metadata (no raw bytes) within MaxFrame.
		rawStart, err := json.Marshal(start)
		if err != nil || len(rawStart) > tether.MaxFrame || len(start.Input.Attachments) != 1 || start.Input.Attachments[0].Data != nil {
			_, _ = fmt.Fprintln(runnerSide, `{"kind":"failure","reason":"start"}`)
			return
		}
		if err := start.Input.ValidateReference(); err != nil {
			_, _ = fmt.Fprintln(runnerSide, `{"kind":"failure","reason":"start"}`)
			return
		}
		var body []byte
		if s.profile == "claude" {
			body, err = json.Marshal(map[string]any{
				"profile": "claude",
				"blocks":  []string{start.Input.Parts[0], start.Input.Attachments[0].Reference()},
			})
		} else {
			body, err = json.Marshal(map[string]any{
				"profile": "codex",
				"prompt":  tether.FormatCodexPrompt(start.Input),
			})
		}
		if err != nil {
			return
		}
		infer, err := json.Marshal(tether.Event{
			Kind:  "infer",
			ID:    1,
			Route: "inference",
			Query: "none",
			Body:  body,
		})
		if err != nil || len(infer) > tether.MaxFrame {
			return
		}
		_, _ = fmt.Fprintln(runnerSide, string(infer))
		var resp tether.Response
		if err := dec.Decode(&resp); err != nil {
			return
		}
		if resp.Kind == "reply" && resp.Final {
			_, _ = fmt.Fprintln(runnerSide, `{"kind":"exited","reason":"cli_exit","evidence":{"code":0,"sent":false},"late":0}`)
		}
	}()
	return stubInstance{hostSide}, nil
}

type stubAttachmentCodec struct{ profile string }

func (stubAttachmentCodec) ToolName(name string) string { return name }
func (stubAttachmentCodec) Encode(a tether.Answer) (json.RawMessage, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(b))
}
func (c stubAttachmentCodec) Verify(route, query string, body json.RawMessage, expected tether.Conversation) error {
	if route != "inference" || query != "none" || len(expected.Input.Attachments) != 1 {
		return tether.ErrAuxiliary
	}
	if c.profile == "claude" {
		var m struct {
			Profile string   `json:"profile"`
			Blocks  []string `json:"blocks"`
		}
		if err := tether.StrictDecode(body, &m); err != nil || m.Profile != "claude" || len(m.Blocks) != 2 {
			return tether.ErrRequest
		}
		if m.Blocks[0] != expected.Input.Parts[0] || m.Blocks[1] != expected.Input.Attachments[0].Reference() {
			return tether.ErrRequest
		}
		return nil
	}
	var m struct {
		Profile string `json:"profile"`
		Prompt  string `json:"prompt"`
	}
	if err := tether.StrictDecode(body, &m); err != nil || m.Profile != "codex" {
		return tether.ErrRequest
	}
	if m.Prompt != tether.FormatCodexPrompt(expected.Input) {
		return tether.ErrRequest
	}
	return nil
}

func TestProfileWithAttachmentRoundTripsValidLargePNG(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, profileID := range []string{"claude", "codex"} {
		t.Run(profileID, func(t *testing.T) {
			p := tether.Profile{
				ID:      profileID,
				Policy:  digest,
				Runtime: runscForTest,
				Config:  tether.Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
				Codec:   stubAttachmentCodec{profile: profileID},
				Starter: stubStarter{t: t, profile: profileID},
			}
			turns := ProfileWithAttachment(t, p, "claude-sonnet-4-6")
			require.Len(t, turns, 1)
			require.Len(t, turns[0].Input.Attachments, 1)
			data := turns[0].Input.Attachments[0].Data
			require.Greater(t, len(data), tether.MaxFrame, "fixture PNG must exceed MaxFrame")
			img, err := png.Decode(bytes.NewReader(data))
			require.NoError(t, err, "round-tripped PNG must decode cleanly for profile %s", profileID)
			require.Greater(t, img.Bounds().Dx(), 0)
			require.Greater(t, img.Bounds().Dy(), 0)
		})
	}
}
