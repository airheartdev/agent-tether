// Command agent-tether runs one bounded attempt from a JSON input on stdin.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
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
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	tether "github.com/airheartdev/agent-tether"
	"github.com/airheartdev/agent-tether/service"
)

const (
	// maxCLIEnvelopeBytes bounds the non-data stdin JSON envelope (instructions,
	// parts, tools, attachment metadata and formatting) separately from inline
	// base64 attachment payloads.
	maxCLIEnvelopeBytes = tether.MaxFrame
	// maxCLISingleEncodedAttachmentBytes bounds the worst-case standard base64
	// expansion of tether.MaxAttachmentBytes for one entry, including quotes.
	maxCLISingleEncodedAttachmentBytes = ((tether.MaxAttachmentBytes+2)/3)*4 + 6
	// maxCLIEncodedAttachmentBytes bounds the worst-case standard base64
	// expansion of tether.MaxTotalAttachmentBytes across up to
	// tether.MaxAttachments entries, including up to two JSON quote bytes per
	// entry.
	maxCLIEncodedAttachmentBytes = ((tether.MaxTotalAttachmentBytes+2)/3)*4 + tether.MaxAttachments*6
)

type localAuthority struct {
	revoked atomic.Bool
}

func (a *localAuthority) revoke() { a.revoked.Store(true) }

func (a *localAuthority) Check(ctx context.Context) error {
	if a.revoked.Load() {
		return tether.ErrRevoked
	}
	return context.Cause(ctx)
}

func (a *localAuthority) CheckLease(ctx context.Context) error {
	if a.revoked.Load() {
		return tether.ErrRevoked
	}
	return context.Cause(ctx)
}

type callbacks struct{ endpoint, executable string }

var errEndpoint = fmt.Errorf("%w: invalid host endpoint", tether.ErrConfig)
var errToolPath = fmt.Errorf("%w: tool executable must have an absolute path", tether.ErrConfig)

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

func loadProfileContext(ctx context.Context, loader func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error), id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
	if cause := context.Cause(ctx); cause != nil {
		return tether.Profile{}, cause
	}
	type loadResult struct {
		profile tether.Profile
		err     error
	}
	done := make(chan loadResult, 1)
	go func() {
		p, err := loader(id, runtime, model, cfg)
		done <- loadResult{profile: p, err: err}
	}()
	select {
	case <-ctx.Done():
		return tether.Profile{}, context.Cause(ctx)
	case res := <-done:
		if cause := context.Cause(ctx); cause != nil {
			return tether.Profile{}, cause
		}
		return res.profile, res.err
	}
}

// cliAttachment and cliInput accept host-only attachment bytes (via inline
// standard base64 "data", or an absolute host file "path" strictly within an
// operator-supplied -attachment-dir allowlist) on stdin without altering
// tether.Attachment's json:"-" boundary for sandbox frames.
type cliAttachment struct {
	ID        string                `json:"id"`
	Kind      tether.AttachmentKind `json:"kind"`
	MediaType string                `json:"media_type"`
	Filename  json.RawMessage       `json:"filename,omitempty"`
	SHA256    json.RawMessage       `json:"sha256,omitempty"`
	Size      json.RawMessage       `json:"size,omitempty"`
	Data      json.RawMessage       `json:"data,omitempty"`
	Path      json.RawMessage       `json:"path,omitempty"`
}

func decodeOptionalString(raw json.RawMessage) (string, bool, error) {
	if len(raw) == 0 {
		return "", false, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", true, tether.ErrInput
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", true, tether.ErrInput
	}
	if s == "" {
		return "", true, tether.ErrInput
	}
	return s, true, nil
}

func decodeOptionalInt64(raw json.RawMessage) (int64, bool, error) {
	if len(raw) == 0 {
		return 0, false, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, true, tether.ErrInput
	}
	var n int64
	if err := json.Unmarshal(trimmed, &n); err != nil {
		return 0, true, tether.ErrInput
	}
	if n <= 0 {
		return 0, true, tether.ErrInput
	}
	return n, true, nil
}

type cliInput struct {
	Instructions string               `json:"instructions"`
	Parts        []string             `json:"parts"`
	Seed         []tether.SeedMessage `json:"seed,omitempty"`
	Attachments  []cliAttachment      `json:"attachments,omitempty"`
	Model        string               `json:"model"`
	MaxTokens    int                  `json:"max_tokens"`
	MaxTurns     int                  `json:"max_turns"`
	Tools        []tether.Definition  `json:"tools"`
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type allowRoot struct {
	cleanDir string
	evalDir  string
	root     *os.Root
}

type attachmentFile interface {
	Stat() (os.FileInfo, error)
	Read([]byte) (int, error)
	Close() error
}

type attachmentAllowlist struct {
	roots    []allowRoot
	openFile func(root *os.Root, rel string) (attachmentFile, error)
}

func openRootContext(ctx context.Context, cleanDir string) (allowRoot, error) {
	if cause := context.Cause(ctx); cause != nil {
		return allowRoot{}, cause
	}
	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return allowRoot{}, cause
		}
		return allowRoot{}, err
	}
	if cause := context.Cause(ctx); cause != nil {
		_ = root.Close()
		return allowRoot{}, cause
	}
	evalDir := cleanDir
	if resolved, err := filepath.EvalSymlinks(cleanDir); err == nil {
		evalDir = filepath.Clean(resolved)
	}
	if cause := context.Cause(ctx); cause != nil {
		_ = root.Close()
		return allowRoot{}, cause
	}
	return allowRoot{cleanDir: cleanDir, evalDir: evalDir, root: root}, nil
}

func openAttachmentAllowlist(ctx context.Context, dirs []string) (*attachmentAllowlist, error) {
	if len(dirs) == 0 {
		return nil, nil
	}
	allow := &attachmentAllowlist{roots: make([]allowRoot, 0, len(dirs))}
	for _, dir := range dirs {
		if dir == "" || !filepath.IsAbs(dir) {
			allow.Close()
			return nil, fmt.Errorf("attachment dir %q: %w", dir, tether.ErrConfig)
		}
		cleanDir := filepath.Clean(dir)
		ar, err := openRootContext(ctx, cleanDir)
		if err != nil {
			allow.Close()
			if cause := context.Cause(ctx); cause != nil && errors.Is(err, cause) {
				return nil, err
			}
			return nil, fmt.Errorf("attachment dir %q: %w: %w", dir, tether.ErrConfig, err)
		}
		allow.roots = append(allow.roots, ar)
	}
	return allow, nil
}

func (a *attachmentAllowlist) Close() {
	if a == nil {
		return
	}
	for _, r := range a.roots {
		_ = r.root.Close()
	}
}

func (a *attachmentAllowlist) resolve(path string) (*os.Root, string, error) {
	if a == nil || len(a.roots) == 0 || !filepath.IsAbs(path) {
		return nil, "", tether.ErrInput
	}
	if slices.Contains(strings.Split(filepath.ToSlash(path), "/"), "..") {
		return nil, "", tether.ErrInput
	}
	cleanPath := filepath.Clean(path)
	for _, r := range a.roots {
		if rel, err := filepath.Rel(r.cleanDir, cleanPath); err == nil && rel != "." && filepath.IsLocal(rel) {
			return r.root, rel, nil
		}
		if r.evalDir != r.cleanDir {
			if rel, err := filepath.Rel(r.evalDir, cleanPath); err == nil && rel != "." && filepath.IsLocal(rel) {
				return r.root, rel, nil
			}
		}
	}
	return nil, "", tether.ErrInput
}

func readAllContext(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	cr, err := newCtxReader(ctx, r)
	if err != nil {
		return nil, err
	}
	defer cr.Close()
	data, err := io.ReadAll(io.LimitReader(cr, limit+1))
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	return data, err
}

func readAttachmentFile(ctx context.Context, allowlist *attachmentAllowlist, path string, maxSingle, maxTotal int64) ([]byte, error) {
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	if maxTotal <= 0 {
		return nil, tether.ErrAttachmentTotalSize
	}
	if maxSingle <= 0 {
		return nil, tether.ErrAttachmentSize
	}
	maxBytes := min(maxSingle, maxTotal)
	root, rel, err := allowlist.resolve(path)
	if err != nil {
		return nil, err
	}
	openFn := allowlist.openFile
	if openFn == nil {
		openFn = openAttachmentFile
	}
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	f, err := openFn(root, rel)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		return nil, fmt.Errorf("read attachment %s: %w: %w", path, tether.ErrInput, err)
	}
	defer f.Close()
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	info, err := f.Stat()
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		return nil, fmt.Errorf("stat attachment %s: %w: %w", path, tether.ErrInput, err)
	}
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	if !info.Mode().IsRegular() {
		return nil, tether.ErrInput
	}
	if info.Size() == 0 {
		return nil, tether.ErrInput
	}
	if info.Size() > maxSingle {
		return nil, tether.ErrAttachmentSize
	}
	if info.Size() > maxTotal {
		return nil, tether.ErrAttachmentTotalSize
	}
	b, err := readAllContext(ctx, ownReadCloser(f), maxBytes)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		return nil, fmt.Errorf("read attachment %s: %w: %w", path, tether.ErrInput, err)
	}
	if int64(len(b)) > maxBytes {
		if maxSingle <= maxTotal {
			return nil, tether.ErrAttachmentSize
		}
		return nil, tether.ErrAttachmentTotalSize
	}
	if len(b) == 0 {
		return nil, tether.ErrInput
	}
	return b, nil
}

func base64DecodedLen(s string) (int64, bool) {
	n := len(s)
	if n == 0 || n%4 != 0 {
		return 0, false
	}
	pad := 0
	if s[n-1] == '=' {
		pad++
		if s[n-2] == '=' {
			pad++
		}
	}
	return int64(n/4*3 - pad), true
}

func readCLIInput(ctx context.Context, r io.Reader, allowlist *attachmentAllowlist) (tether.Input, error) {
	envBytes, extractedData, err := scanCLIInput(ctx, r)
	if err != nil {
		if cause := context.Cause(ctx); cause != nil && errors.Is(err, cause) {
			return tether.Input{}, cause
		}
		return tether.Input{}, err
	}
	var raw cliInput
	if err := tether.StrictDecodeContext(ctx, envBytes, &raw); err != nil {
		return tether.Input{}, err
	}
	if len(raw.Attachments) > tether.MaxAttachments {
		return tether.Input{}, tether.ErrAttachmentCount
	}
	decodedData := make(map[int]string, len(extractedData))
	for i := range raw.Attachments {
		rawData, ok := extractedData[i]
		if !ok {
			continue
		}
		var s string
		if err := tether.StrictDecodeLimitContext(ctx, rawData, maxCLISingleEncodedAttachmentBytes, &s); err != nil {
			if cause := context.Cause(ctx); cause != nil && errors.Is(err, cause) {
				return tether.Input{}, cause
			}
			return tether.Input{}, fmt.Errorf("attachment %d: %w", i, err)
		}
		decodedData[i] = s
	}
	var attachments []tether.Attachment
	if len(raw.Attachments) > 0 {
		seenIDs := make(map[string]bool, len(raw.Attachments))
		for i, a := range raw.Attachments {
			if seenIDs[a.ID] {
				return tether.Input{}, fmt.Errorf("attachment %d: %w", i, tether.ErrInput)
			}
			seenIDs[a.ID] = true
		}
		attachments = make([]tether.Attachment, len(raw.Attachments))
		var totalBytes int64
		for i, a := range raw.Attachments {
			if cause := context.Cause(ctx); cause != nil {
				return tether.Input{}, cause
			}
			filename, _, fnErr := decodeOptionalString(a.Filename)
			if fnErr != nil {
				return tether.Input{}, fmt.Errorf("attachment %d: %w", i, fnErr)
			}
			wantSHA, hasSHA, shaErr := decodeOptionalString(a.SHA256)
			if shaErr != nil {
				return tether.Input{}, fmt.Errorf("attachment %d: %w", i, shaErr)
			}
			wantSize, hasSize, sizeErr := decodeOptionalInt64(a.Size)
			if sizeErr != nil {
				return tether.Input{}, fmt.Errorf("attachment %d: %w", i, sizeErr)
			}
			dataStr, hasData := decodedData[i]
			if hasData && dataStr == "" {
				return tether.Input{}, fmt.Errorf("attachment %d: %w", i, tether.ErrInput)
			}
			pathStr, hasPath, pathErr := decodeOptionalString(a.Path)
			if pathErr != nil {
				return tether.Input{}, fmt.Errorf("attachment %d: %w", i, pathErr)
			}
			if hasData == hasPath {
				return tether.Input{}, fmt.Errorf("attachment %d: %w", i, tether.ErrInput)
			}
			remaining := int64(tether.MaxTotalAttachmentBytes) - totalBytes
			if remaining <= 0 {
				return tether.Input{}, fmt.Errorf("attachment %d: %w", i, tether.ErrAttachmentTotalSize)
			}
			maxEntry := min(int64(tether.MaxAttachmentBytes), remaining)
			sizeLimitErr := func(n int64) error {
				if n > tether.MaxAttachmentBytes {
					return tether.ErrAttachmentSize
				}
				return tether.ErrAttachmentTotalSize
			}
			if hasSize && wantSize > maxEntry {
				return tether.Input{}, fmt.Errorf("attachment %d: %w", i, sizeLimitErr(wantSize))
			}
			var data []byte
			if hasData {
				if strings.ContainsAny(dataStr, "\r\n") {
					return tether.Input{}, fmt.Errorf("attachment %d: %w", i, tether.ErrInput)
				}
				decodedLen, ok := base64DecodedLen(dataStr)
				if !ok || decodedLen == 0 {
					return tether.Input{}, fmt.Errorf("attachment %d: %w", i, tether.ErrInput)
				}
				if decodedLen > maxEntry {
					return tether.Input{}, fmt.Errorf("attachment %d: %w", i, sizeLimitErr(decodedLen))
				}
				decoded, decErr := base64.StdEncoding.Strict().DecodeString(dataStr)
				if decErr != nil || len(decoded) == 0 {
					return tether.Input{}, fmt.Errorf("attachment %d: %w", i, tether.ErrInput)
				}
				if int64(len(decoded)) > maxEntry {
					return tether.Input{}, fmt.Errorf("attachment %d: %w", i, sizeLimitErr(int64(len(decoded))))
				}
				data = decoded
			} else {
				loaded, loadErr := readAttachmentFile(ctx, allowlist, pathStr, tether.MaxAttachmentBytes, remaining)
				if loadErr != nil {
					if cause := context.Cause(ctx); cause != nil && errors.Is(loadErr, cause) {
						return tether.Input{}, loadErr
					}
					return tether.Input{}, fmt.Errorf("attachment %d: %w", i, loadErr)
				}
				data = loaded
			}
			att, attErr := tether.NewAttachment(a.ID, a.Kind, a.MediaType, filename, data)
			if attErr != nil {
				return tether.Input{}, fmt.Errorf("attachment %d: %w", i, attErr)
			}
			if hasSHA && wantSHA != att.SHA256 {
				return tether.Input{}, fmt.Errorf("attachment %d: %w", i, tether.ErrInput)
			}
			if hasSize && wantSize != att.Size {
				return tether.Input{}, fmt.Errorf("attachment %d: %w", i, tether.ErrInput)
			}
			totalBytes += att.Size
			attachments[i] = att
		}
	}
	in := tether.Input{
		Instructions: raw.Instructions,
		Parts:        raw.Parts,
		Seed:         raw.Seed,
		Attachments:  attachments,
		Model:        raw.Model,
		MaxTokens:    raw.MaxTokens,
		MaxTurns:     raw.MaxTurns,
		Tools:        raw.Tools,
	}
	if err := in.Validate(); err != nil {
		return tether.Input{}, err
	}
	return in, nil
}

// hostAttachment, hostInput and hostConversation serialize host-owned
// Attachment.Data exclusively for the trusted host model endpoint.
type hostAttachment struct {
	ID        string                `json:"id"`
	Kind      tether.AttachmentKind `json:"kind"`
	MediaType string                `json:"media_type"`
	Filename  string                `json:"filename,omitempty"`
	SHA256    string                `json:"sha256"`
	Size      int64                 `json:"size"`
	Data      []byte                `json:"data"`
}

type hostInput struct {
	Instructions string               `json:"instructions"`
	Parts        []string             `json:"parts"`
	Seed         []tether.SeedMessage `json:"seed,omitempty"`
	Attachments  []hostAttachment     `json:"attachments,omitempty"`
	Model        string               `json:"model"`
	MaxTokens    int                  `json:"max_tokens"`
	MaxTurns     int                  `json:"max_turns"`
	Tools        []tether.Definition  `json:"tools"`
}

type hostConversation struct {
	Input   hostInput         `json:"Input"`
	History []tether.Exchange `json:"History"`
}

func marshalHostConversation(v tether.Conversation) ([]byte, error) {
	var atts []hostAttachment
	if len(v.Input.Attachments) > 0 {
		atts = make([]hostAttachment, len(v.Input.Attachments))
		for i, a := range v.Input.Attachments {
			atts[i] = hostAttachment{
				ID:        a.ID,
				Kind:      a.Kind,
				MediaType: a.MediaType,
				Filename:  a.Filename,
				SHA256:    a.SHA256,
				Size:      a.Size,
				Data:      a.Data,
			}
		}
	}
	payload := hostConversation{
		Input: hostInput{
			Instructions: v.Input.Instructions,
			Parts:        v.Input.Parts,
			Seed:         v.Input.Seed,
			Attachments:  atts,
			Model:        v.Input.Model,
			MaxTokens:    v.Input.MaxTokens,
			MaxTurns:     v.Input.MaxTurns,
			Tools:        v.Input.Tools,
		},
		History: v.History,
	}
	return json.Marshal(payload)
}

func (c callbacks) model(ctx context.Context, v tether.Conversation) (answer tether.Answer, fault tether.CallbackError) {
	b, err := marshalHostConversation(v)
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
	fault.Independent = badReply(tether.ErrResponse, readJSON(res.Body, &answer))
	if ctx.Err() != nil && (errors.Is(fault.Independent, ctx.Err()) || errors.Is(fault.Independent, context.Cause(ctx))) {
		fault = tether.CallbackError{Interrupted: true}
	}
	return
}

// badReply marks a reply that could not be decoded as kind, since a bare decode
// error reads as a mistake in the caller's own configuration. A reply that is
// too large keeps its limit error.
func badReply(kind, err error) error {
	if err == nil || errors.Is(err, tether.ErrSize) {
		return err
	}
	return fmt.Errorf("%w: %w", kind, err)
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
	fault.Independent = badReply(tether.ErrOutput, tether.StrictDecode(out.data.Bytes(), &result))
	return
}

type cliRunError struct {
	err   error
	coded tether.CodedError
}

func (e *cliRunError) Error() string { return e.err.Error() }
func (e *cliRunError) Unwrap() error { return e.err }

type terminalOutput struct {
	tether.Result
	Revoked   bool             `json:"Revoked,omitempty"`
	Error     string           `json:"Error,omitempty"`
	ErrorCode tether.ErrorCode `json:"ErrorCode,omitempty"`
	NotSent   bool             `json:"NotSent"`
}

type runOptions struct {
	profileLoader func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error)
	signals       <-chan os.Signal
	// onSignalHandled runs once a signal has taken effect on an attempt, so a
	// test can act strictly after it.
	onSignalHandled func()
	onToolWrap      func(tether.Tool) tether.Tool
	// recordStarter replaces the Docker starter for the record subcommand in tests.
	recordStarter tether.Starter
}

func execute(ctx context.Context, args []string, input io.Reader, output io.Writer) error {
	return executeWithOptions(ctx, args, input, output, runOptions{})
}

func executeWithOptions(ctx context.Context, args []string, input io.Reader, output io.Writer, opts runOptions) error {
	if len(args) > 0 && args[0] == "serve" {
		return executeServe(ctx, args[1:], opts.signals)
	}
	if len(args) > 0 && args[0] == "record" {
		// main traps SIGINT and SIGTERM for the attempt path, so the record
		// subcommand stops on the same signals through its context.
		recordCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		if opts.signals != nil {
			go func() {
				select {
				case <-opts.signals:
					cancel()
				case <-recordCtx.Done():
				}
			}()
		}
		return executeRecord(recordCtx, args[1:], output, opts.recordStarter)
	}
	flags := flag.NewFlagSet("agent-tether", flag.ContinueOnError)
	var c callbacks
	var attachmentDirs stringList
	flags.StringVar(&c.endpoint, "endpoint", "", "The model endpoint receives a JSON conversation.")
	flags.StringVar(&c.executable, "tool", "", "The absolute executable receives a JSON call on stdin.")
	flags.Var(&attachmentDirs, "attachment-dir", "Allow attachment file paths strictly within this absolute directory (repeatable; disabled by default).")
	profile := flags.String("profile", "", "Select claude, codex, or a profile from -profiles.")
	profilesDir := flags.String("profiles", "", "Also load host-supplied profile policies (*.json) and fixtures (fixtures/*.json) from this absolute directory.")
	image := flags.String("image", "", "Supply an immutable local Docker image ID.")
	runtime := flags.String("runtime", tether.DefaultProductionRuntime, "Select runsc (default), runc (requires -allow-runc), or insecure-dev (requires -allow-insecure-dev).")
	allowRunc := flags.Bool("allow-runc", false, "Allow host-kernel runc instead of the default gVisor (runsc) production runtime.")
	allowInsecureDev := flags.Bool("allow-insecure-dev", false, "Allow the unisolated insecure-dev runtime on developer workstations.")
	devExecutable := flags.String("dev-executable", "", "Local CLI executable for insecure-dev mode.")
	timeout := flags.Duration("timeout", 2*time.Minute, "Limit the complete attempt.")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return fmt.Errorf("%w: %w", tether.ErrConfig, err)
	}
	if flags.NArg() != 0 || *timeout <= 0 {
		return tether.ErrConfig
	}

	timeoutCtx, cancelTimeout := context.WithTimeout(ctx, *timeout)
	defer cancelTimeout()
	runCtx, cancelCause := context.WithCancelCause(timeoutCtx)
	defer cancelCause(nil)

	auth := &localAuthority{}
	handleSignal := func(sig os.Signal) {
		if sig == syscall.SIGTERM {
			auth.revoke()
			cancelCause(tether.ErrRevoked)
		} else {
			cancelCause(context.Canceled)
		}
		if opts.onSignalHandled != nil {
			opts.onSignalHandled()
		}
	}
	if opts.signals != nil {
		select {
		case sig, ok := <-opts.signals:
			if ok {
				handleSignal(sig)
			}
		default:
			done := make(chan struct{})
			defer close(done)
			go func() {
				select {
				case sig, ok := <-opts.signals:
					if ok {
						handleSignal(sig)
					}
				case <-runCtx.Done():
				case <-done:
				}
			}()
		}
	}

	finishError := func(r tether.Result, err error) error {
		coded := tether.ClassifyError(err, r.ModelCalls)
		revoked := errors.Is(err, tether.ErrRevoked)
		out := terminalOutput{
			Result:    r,
			Revoked:   revoked,
			Error:     string(coded.Code),
			ErrorCode: coded.Code,
			NotSent:   coded.NotSent,
		}
		if revoked && out.Reason == "" {
			out.Reason = "revoked"
		}
		_ = json.NewEncoder(output).Encode(out)
		return &cliRunError{err: err, coded: coded}
	}

	if cause := context.Cause(runCtx); cause != nil {
		return finishError(tether.Result{}, cause)
	}

	allowlist, err := openAttachmentAllowlist(runCtx, attachmentDirs)
	if err != nil {
		if cause := context.Cause(runCtx); cause != nil {
			return finishError(tether.Result{}, cause)
		}
		return finishError(tether.Result{}, err)
	}
	defer allowlist.Close()
	in, err := readCLIInput(runCtx, input, allowlist)
	if err != nil {
		if cause := context.Cause(runCtx); cause != nil {
			return finishError(tether.Result{}, cause)
		}
		// C7: a malformed or refused stdin document is the caller's input, so
		// it classifies as config unless it already carries a size or config
		// sentinel.
		if !errors.Is(err, tether.ErrSize) && !errors.Is(err, tether.ErrConfig) && !errors.Is(err, tether.ErrInput) {
			err = fmt.Errorf("%w: %w", tether.ErrInput, err)
		}
		return finishError(tether.Result{}, err)
	}
	if cause := context.Cause(runCtx); cause != nil {
		return finishError(tether.Result{}, cause)
	}
	if err := c.validate(len(in.Tools) > 0); err != nil {
		return finishError(tether.Result{}, err)
	}
	cfg := tether.Config{Image: *image, Heartbeat: time.Second, Lease: 15 * time.Second, Grace: 2 * time.Second}
	loader := opts.profileLoader
	// The flags are the operator's runtime policy, and this is the one place
	// the named runtime is admitted under it: runc needs -allow-runc,
	// insecure-dev needs -allow-insecure-dev, and production admits gVisor only.
	admitted, err := tether.RuntimePolicy{AllowRunc: *allowRunc, AllowInsecureDev: *allowInsecureDev}.Admit(*runtime)
	if err != nil {
		return finishError(tether.Result{}, err)
	}
	if *runtime == tether.RuntimeInsecureDev {
		// The insecure-dev runtime runs the agent CLI with no container
		// isolation. It is opt-in for developer workstations only; Host.Run
		// refuses it again when the production environment marker is set.
		// Host-supplied profiles run in the box only, where the image pins them.
		if *profilesDir != "" {
			return finishError(tether.Result{}, fmt.Errorf("%w: -profiles cannot be combined with the insecure-dev runtime: %w", errProfilesDir, tether.ErrConfig))
		}
		var relayCmd []string
		if exe, e := os.Executable(); e == nil && exe != "" {
			relayCmd = []string{exe, "-dev-relay"}
		}
		starter, serr := tether.NewInsecureDevStarter(tether.InsecureDevOptions{
			ConfirmInsecureDev: true,
			Executable:         *devExecutable,
			RelayCommand:       relayCmd,
		})
		if serr != nil {
			return finishError(tether.Result{}, serr)
		}
		loader = func(id string, rt tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
			return tether.InsecureDevProfile(id, rt, model, cfg, starter)
		}
	} else {
		if in.Model == "" || cfg.Validate() != nil {
			return finishError(tether.Result{}, tether.ErrConfig)
		}
		if loader == nil && *profilesDir != "" {
			reg, rerr := profileRegistry(*profilesDir)
			if rerr != nil {
				return finishError(tether.Result{}, rerr)
			}
			loader = func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
				// As below, the policy is bound to the Docker daemon's
				// architecture under the attempt timeout.
				return reg.DockerProfile(runCtx, id, runtime, model, cfg)
			}
		}
		if loader == nil {
			loader = func(id string, runtime tether.AdmittedRuntime, model string, cfg tether.Config) (tether.Profile, error) {
				if _, err := tether.PolicyFileSHA256(id); err != nil {
					return tether.Profile{}, err
				}
				// Bind the policy to the Docker daemon's architecture, not the host's.
				// runCtx carries -timeout, so a stalled daemon cannot hang the CLI.
				return tether.BuiltinForDocker(runCtx, id, runtime, model, cfg)
			}
		}
	}
	p, err := loadProfileContext(runCtx, loader, *profile, admitted, in.Model, cfg)
	if err != nil {
		if cause := context.Cause(runCtx); cause != nil {
			return finishError(tether.Result{}, cause)
		}
		return finishError(tether.Result{}, err)
	}
	if cause := context.Cause(runCtx); cause != nil {
		return finishError(tether.Result{}, cause)
	}

	toolFn := c.tool
	if opts.onToolWrap != nil {
		toolFn = opts.onToolWrap(toolFn)
	}
	h := tether.Host{Profile: p, Authority: auth, Model: c.model, Tool: toolFn}
	r, err := h.Run(runCtx, in)
	if err != nil {
		return finishError(r, err)
	}
	return json.NewEncoder(output).Encode(r)
}

func executeServe(ctx context.Context, args []string, signals <-chan os.Signal) error {
	flags := flag.NewFlagSet("agent-tether serve", flag.ContinueOnError)
	socketPath := flags.String("socket", "", "Unix domain socket path for the C1 HTTP+JSON service.")
	allowRunc := flags.Bool("allow-runc", false, "Allow requests to select host-kernel runc instead of the default gVisor (runsc) production runtime.")
	profilesDir := flags.String("profiles", "", "Also load host-supplied profile policies (*.json) and fixtures (fixtures/*.json) from this absolute directory.")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return fmt.Errorf("%w: %w", tether.ErrConfig, err)
	}
	if flags.NArg() != 0 || *socketPath == "" {
		return tether.ErrConfig
	}
	select {
	case <-ctx.Done():
		return nil
	default:
	}
	if signals != nil {
		select {
		case <-signals:
			return nil
		default:
		}
	}
	opts := service.Options{SocketPath: *socketPath, AllowRunc: *allowRunc}
	if *profilesDir != "" {
		reg, err := profileRegistry(*profilesDir)
		if err != nil {
			return err
		}
		opts.Registry = reg
	}
	srv, err := service.New(opts)
	if err != nil {
		return err
	}
	defer srv.Close()
	if signals != nil {
		select {
		case <-signals:
		case <-ctx.Done():
		}
		return nil
	}
	<-ctx.Done()
	return nil
}

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "-dev-relay" {
		network := os.Getenv("AGENT_TETHER_TOOL_NETWORK")
		address := os.Getenv("AGENT_TETHER_TOOL_SOCKET")
		if len(os.Args) >= 4 {
			network = os.Args[2]
			address = os.Args[3]
		}
		if err := tether.RunDevRelay(network, address, os.Stdin, os.Stdout); err != nil {
			os.Exit(125)
		}
		return
	}
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	stdin, closeStdin, stdinErr := prepareInterruptibleStdin(os.Stdin)
	if stdinErr != nil {
		stdin = failingReader{err: stdinErr}
	}
	err := executeWithOptions(context.Background(), os.Args[1:], stdin, os.Stdout, runOptions{signals: sigCh})
	closeStdin()
	signal.Stop(sigCh)
	var platform *tether.PlatformError
	if errors.As(err, &platform) {
		// Platform names carry no secrets; say why the box was refused.
		fmt.Fprintf(os.Stderr, "Attempt refused: %v.\n", platform)
		os.Exit(1)
	}
	if errors.Is(err, tether.ErrRuntimeUnavailable) {
		fmt.Fprintln(os.Stderr, "Attempt refused: Docker did not report the runsc (gVisor) runtime. Install gVisor on a Linux host, or pass -runtime runc -allow-runc for development.")
		os.Exit(1)
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		coded := tether.ClassifyError(err, 0)
		var re *cliRunError
		if errors.As(err, &re) {
			coded = re.coded
		}
		fmt.Fprintf(os.Stderr, "Attempt failed (code=%s not_sent=%t). Check the configuration and callback logs.\n", coded.Code, coded.NotSent)
		os.Exit(1)
	}
}
