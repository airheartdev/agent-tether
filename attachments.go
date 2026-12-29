package agenttether

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	// ErrAttachmentCount reports that an input exceeds MaxAttachments.
	ErrAttachmentCount = errors.New("attachment count exceeds its bound")
	// ErrAttachmentSize reports that a single attachment exceeds MaxAttachmentBytes.
	ErrAttachmentSize = errors.New("attachment exceeds its byte bound")
	// ErrAttachmentTotalSize reports that cumulative attachment bytes exceed MaxTotalAttachmentBytes.
	ErrAttachmentTotalSize = errors.New("attachments exceed cumulative byte bound")
)

// AttachmentKind identifies a non-text input kind carried by reference into the sandbox.
type AttachmentKind string

const (
	AttachmentImage    AttachmentKind = "image"
	AttachmentDocument AttachmentKind = "document"

	// MaxAttachments bounds the number of attachments in a single attempt.
	MaxAttachments = 16
	// MaxAttachmentBytes bounds the raw byte length of a single attachment (16 MiB).
	MaxAttachmentBytes = 16 << 20
	// MaxTotalAttachmentBytes bounds the cumulative raw bytes across all attachments in an attempt (32 MiB).
	MaxTotalAttachmentBytes = 32 << 20
)

// Attachment is a host-owned non-text input part (image or document).
// Raw bytes stay on the host (omitted from JSON) so large inputs cross the
// sandbox boundary only by SHA-256 hash reference, keeping every frame within
// MaxFrame and compatible with --network=none.
type Attachment struct {
	ID        string         `json:"id"`
	Kind      AttachmentKind `json:"kind"`
	MediaType string         `json:"media_type"`
	Filename  string         `json:"filename,omitempty"`
	SHA256    string         `json:"sha256"`
	Size      int64          `json:"size"`
	Data      []byte         `json:"-"`
}

var (
	attachmentIDPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	attachmentHashPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	attachmentSum256      = sha256.Sum256
)

func validateAttachmentMetadata(id string, kind AttachmentKind, mediaType, filename string) error {
	if !attachmentIDPattern.MatchString(id) ||
		!allowedAttachmentMediaType(kind, mediaType) ||
		!validAttachmentFilename(filename) {
		return ErrInput
	}
	return nil
}

// NewAttachment constructs a validated Attachment from host-owned bytes.
func NewAttachment(id string, kind AttachmentKind, mediaType, filename string, data []byte) (Attachment, error) {
	if len(data) == 0 {
		return Attachment{}, ErrInput
	}
	if int64(len(data)) > MaxAttachmentBytes {
		return Attachment{}, ErrAttachmentSize
	}
	if err := validateAttachmentMetadata(id, kind, mediaType, filename); err != nil {
		return Attachment{}, err
	}
	owned := bytes.Clone(data)
	return Attachment{
		ID:        id,
		Kind:      kind,
		MediaType: mediaType,
		Filename:  filename,
		SHA256:    fmt.Sprintf("%x", attachmentSum256(owned)),
		Size:      int64(len(owned)),
		Data:      owned,
	}, nil
}

func allowedAttachmentMediaType(kind AttachmentKind, mediaType string) bool {
	switch kind {
	case AttachmentImage:
		switch mediaType {
		case "image/png", "image/jpeg", "image/gif", "image/webp":
			return true
		}
	case AttachmentDocument:
		switch mediaType {
		case "application/pdf", "text/plain":
			return true
		}
	}
	return false
}

func validAttachmentFilename(name string) bool {
	if name == "" {
		return true
	}
	if len(name) > 128 || !utf8.ValidString(name) || strings.TrimSpace(name) == "" {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == ']' || r == '[' {
			return false
		}
	}
	return true
}

// ValidateReference checks attachment metadata, media-type allowlist, and
// digest format for reference-only wire frames (such as Start frames decoded
// inside the sandbox where Attachment.Data is omitted). When Data is present,
// it must match Size and SHA256.
func (a Attachment) ValidateReference() error {
	if err := validateAttachmentMetadata(a.ID, a.Kind, a.MediaType, a.Filename); err != nil {
		return err
	}
	if !attachmentHashPattern.MatchString(a.SHA256) || a.Size <= 0 {
		return ErrInput
	}
	if a.Size > MaxAttachmentBytes || int64(len(a.Data)) > MaxAttachmentBytes {
		return ErrAttachmentSize
	}
	if len(a.Data) > 0 {
		if int64(len(a.Data)) != a.Size {
			return ErrInput
		}
		if fmt.Sprintf("%x", attachmentSum256(a.Data)) != a.SHA256 {
			return ErrInput
		}
	}
	return nil
}

// Validate checks a host-owned Attachment before launch, requiring non-empty
// Data whose byte length and SHA-256 digest match Size and SHA256.
func (a Attachment) Validate() error {
	if len(a.Data) == 0 {
		return ErrInput
	}
	return a.ValidateReference()
}

func validateAttachments(attachments []Attachment, requireBytes bool) error {
	if len(attachments) > MaxAttachments {
		return ErrAttachmentCount
	}
	seen := make(map[string]bool, len(attachments))
	var totalBytes int64
	for i, a := range attachments {
		var err error
		if requireBytes {
			err = a.Validate()
		} else {
			err = a.ValidateReference()
		}
		if err != nil {
			return fmt.Errorf("attachment %d: %w", i, err)
		}
		if seen[a.ID] {
			return fmt.Errorf("attachment %d: %w", i, ErrInput)
		}
		seen[a.ID] = true
		if a.Size > MaxTotalAttachmentBytes-totalBytes {
			return fmt.Errorf("attachment %d: %w", i, ErrAttachmentTotalSize)
		}
		totalBytes += a.Size
	}
	return nil
}

func cloneAttachments(attachments []Attachment) []Attachment {
	if attachments == nil {
		return nil
	}
	out := make([]Attachment, len(attachments))
	for i, a := range attachments {
		a.Data = bytes.Clone(a.Data)
		out[i] = a
	}
	return out
}

// Reference returns the canonical hash-reference token sent into the sandbox
// in place of raw attachment bytes.
func (a Attachment) Reference() string {
	if a.Filename != "" {
		return fmt.Sprintf("[agent-tether:attachment kind=%s id=%s media_type=%s sha256=%s size=%d filename=%s]", a.Kind, a.ID, a.MediaType, a.SHA256, a.Size, a.Filename)
	}
	return fmt.Sprintf("[agent-tether:attachment kind=%s id=%s media_type=%s sha256=%s size=%d]", a.Kind, a.ID, a.MediaType, a.SHA256, a.Size)
}

// FormatCodexPrompt builds the prompt passed on stdin to the Codex CLI and
// expected back by the Codex wire codec: the seed-aware CodexAttemptPrompt
// followed by one reference line per attachment.
func FormatCodexPrompt(in Input) string {
	prompt := CodexAttemptPrompt(in)
	// An empty prompt still carries its attachment references; dropping them
	// would send the model none of the attachment context.
	if len(in.Attachments) == 0 {
		return prompt
	}
	var b strings.Builder
	b.WriteString(prompt)
	for _, att := range in.Attachments {
		b.WriteByte('\n')
		b.WriteString(att.Reference())
	}
	return b.String()
}

func matchesBase64Digest(encoded string, att Attachment) bool {
	if encoded == "" || strings.ContainsAny(encoded, "\r\n") {
		return false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return false
	}
	if int64(len(decoded)) != att.Size {
		return false
	}
	return fmt.Sprintf("%x", sha256.Sum256(decoded)) == att.SHA256
}

// verifyClaudeAttachmentBlock verifies a Claude Messages API user content block
// against an expected host Attachment. It always accepts the canonical hash
// reference text block (which carries every declared metadata field and keeps
// frames within MaxFrame). Inline base64 image/document blocks are accepted
// only when the inline representation can preserve all declared metadata
// (Filename must be empty because Claude inline blocks carry no filename field)
// and decoded bytes match SHA256 and Size. Remote URL sources are always
// refused (network-off compatible).
func verifyClaudeAttachmentBlock(block fields, att Attachment, maxFrame int) bool {
	if textBlockWithLimit(block, maxFrame) {
		return eqWithLimit(block["text"], att.Reference(), maxFrame)
	}
	if att.Filename != "" {
		return false
	}
	if !names(block, "type source cache_control") || !eqWithLimit(block["type"], string(att.Kind), maxFrame) {
		return false
	}
	if block["cache_control"] != nil && !eqWithLimit(block["cache_control"], record{"type": "ephemeral"}, maxFrame) {
		return false
	}
	var src fields
	if StrictDecodeWithLimit(block["source"], &src, maxFrame) != nil || src == nil {
		return false
	}
	if !names(src, "type media_type data") || !eqWithLimit(src["type"], "base64", maxFrame) || !eqWithLimit(src["media_type"], att.MediaType, maxFrame) {
		return false
	}
	data, ok := decodeString(src["data"])
	if !ok {
		return false
	}
	return matchesBase64Digest(data, att)
}

// verifyCodexAttachmentBlock verifies a Codex Responses API user content block
// against an expected host Attachment. It always accepts the canonical hash
// reference input_text block. Inline blocks are accepted only when the wire
// representation preserves all declared metadata and decoded bytes match SHA256
// and Size: input_image carries no filename field so Filename must be empty;
// input_file carries filename and must use a data:<media_type>;base64, URL so
// MediaType is attested. Remote HTTP/HTTPS URLs are always refused
// (network-off compatible).
func verifyCodexAttachmentBlock(block fields, att Attachment, maxFrame int) bool {
	if names(block, "type text") && eqWithLimit(block["type"], "input_text", maxFrame) {
		return eqWithLimit(block["text"], att.Reference(), maxFrame)
	}
	switch att.Kind {
	case AttachmentImage:
		if att.Filename != "" {
			return false
		}
		if !names(block, "type image_url") || !eqWithLimit(block["type"], "input_image", maxFrame) {
			return false
		}
		prefix := "data:" + att.MediaType + ";base64,"
		dataURL, ok := decodeString(block["image_url"])
		if !ok {
			return false
		}
		b64, ok := strings.CutPrefix(dataURL, prefix)
		if !ok {
			return false
		}
		return matchesBase64Digest(b64, att)
	case AttachmentDocument:
		if !names(block, "type filename file_data") || !eqWithLimit(block["type"], "input_file", maxFrame) {
			return false
		}
		if att.Filename == "" {
			if block["filename"] != nil {
				return false
			}
		} else if !eqWithLimit(block["filename"], att.Filename, maxFrame) {
			return false
		}
		fileData, ok := decodeString(block["file_data"])
		if !ok {
			return false
		}
		prefix := "data:" + att.MediaType + ";base64,"
		b64, ok := strings.CutPrefix(fileData, prefix)
		if !ok {
			return false
		}
		return matchesBase64Digest(b64, att)
	default:
		return false
	}
}

func verifyCodexUserContent(blocks []fields, in Input, maxFrame int) bool {
	if len(in.Attachments) == 0 {
		return len(blocks) == 1 && names(blocks[0], "type text") && eqWithLimit(blocks[0]["type"], "input_text", maxFrame) && eqWithLimit(blocks[0]["text"], in.Parts[0]+"\n", maxFrame)
	}
	if len(blocks) == 1 {
		return names(blocks[0], "type text") && eqWithLimit(blocks[0]["type"], "input_text", maxFrame) && eqWithLimit(blocks[0]["text"], FormatCodexPrompt(in)+"\n", maxFrame)
	}
	if len(blocks) != 1+len(in.Attachments) {
		return false
	}
	if !names(blocks[0], "type text") || !eqWithLimit(blocks[0]["type"], "input_text", maxFrame) {
		return false
	}
	if !eqWithLimit(blocks[0]["text"], in.Parts[0], maxFrame) && !eqWithLimit(blocks[0]["text"], in.Parts[0]+"\n", maxFrame) {
		return false
	}
	for i, att := range in.Attachments {
		if !verifyCodexAttachmentBlock(blocks[1+i], att, maxFrame) {
			return false
		}
	}
	return true
}
