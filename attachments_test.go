package agenttether

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/airheartdev/agent-tether/internal/testpng"
	"github.com/stretchr/testify/require"
)

func TestAttachmentValidationAndFrameBounds(t *testing.T) {
	// A valid PNG exceeding MaxFrame must stay within MaxFrame in Start frames
	// because raw bytes remain host-side.
	largePNG, _ := testpng.Generate(t, 320, 320, true)
	require.Greater(t, len(largePNG), MaxFrame)
	att, err := NewAttachment("img-1", AttachmentImage, "image/png", "diagram.png", largePNG)
	require.NoError(t, err)
	require.Equal(t, int64(len(largePNG)), att.Size)
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(largePNG)), att.SHA256)

	in := Input{
		Instructions: "Describe the image.",
		Parts:        []string{"What is in this diagram?"},
		Attachments:  []Attachment{att},
		Model:        "claude-sonnet-4-6",
		MaxTokens:    1024,
		MaxTurns:     2,
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
	}
	require.NoError(t, in.Validate())

	start := Start{
		Kind:        "start",
		Protocol:    ProtocolVersion,
		Profile:     "claude",
		Policy:      "sha256:" + strings.Repeat("a", 64),
		Runtime:     "runsc",
		Memory:      1 << 30,
		Input:       in,
		LeaseMillis: 5000,
	}
	wire, err := encodeFrame(start)
	require.NoError(t, err)
	require.Less(t, len(wire), MaxFrame)
	require.NotContains(t, string(wire), base64.StdEncoding.EncodeToString(largePNG[:64]))

	// Runner decodes Start without raw bytes and validates as reference-only,
	// while host-side Validate rejects missing bytes.
	var decoded Start
	require.NoError(t, StrictDecode(wire, &decoded))
	require.Len(t, decoded.Input.Attachments, 1)
	require.Nil(t, decoded.Input.Attachments[0].Data)
	require.Equal(t, att.SHA256, decoded.Input.Attachments[0].SHA256)
	require.NoError(t, decoded.Input.ValidateReference())
	require.ErrorIs(t, decoded.Input.Validate(), ErrInput)

	// Host Model callback receives a private copy of Attachment.Data (HOST-1).
	var seen []byte
	loop, err := newLoop(in, func(_ context.Context, c Conversation) (Answer, CallbackError) {
		seen = append([]byte(nil), c.Input.Attachments[0].Data...)
		c.Input.Attachments[0].Data[0] = 0x00 // mutate callback copy
		return Answer{Text: "A diagram."}, CallbackError{}
	}, noTool, syntheticCodec{})
	require.NoError(t, err)
	in.Attachments[0].Data[0] = 0xff // mutate caller copy
	_, err = loop.inferWithHook(t.Context(), "inference", "none", json.RawMessage(`{"valid":true}`), nil)
	require.NoError(t, err)
	require.Equal(t, largePNG, seen)
	decodedImg, err := png.Decode(bytes.NewReader(seen))
	require.NoError(t, err)
	require.Equal(t, image.Rect(0, 0, 320, 320), decodedImg.Bounds())
	require.Equal(t, byte(0x89), loop.conversation.Input.Attachments[0].Data[0])
}

func TestAttachmentValidationRejectsInvalid(t *testing.T) {
	pngBytes, _ := testpng.Generate(t, 4, 4, false)
	valid, err := NewAttachment("img-1", AttachmentImage, "image/png", "a.png", pngBytes)
	require.NoError(t, err)

	badDigest := valid
	badDigest.SHA256 = strings.Repeat("0", 64)

	badSize := valid
	badSize.Size = 999

	badMedia := valid
	badMedia.MediaType = "application/pdf" // document media type on image kind

	badKind := valid
	badKind.Kind = "video"

	badID := valid
	badID.ID = "../escape"

	badFilename := valid
	badFilename.Filename = "dir/file.png"

	emptyData := Attachment{ID: "img-2", Kind: AttachmentImage, MediaType: "image/png", SHA256: valid.SHA256, Size: 0}

	for name, att := range map[string]Attachment{
		"digest_mismatch": badDigest,
		"size_mismatch":   badSize,
		"wrong_media":     badMedia,
		"unknown_kind":    badKind,
		"bad_id":          badID,
		"bad_filename":    badFilename,
		"zero_size":       emptyData,
	} {
		t.Run(name, func(t *testing.T) {
			in := Input{
				Instructions: "Test",
				Parts:        []string{"Hello"},
				Attachments:  []Attachment{att},
				Model:        "claude-sonnet-4-6",
				MaxTokens:    128,
				MaxTurns:     1,
			}
			require.ErrorIs(t, in.Validate(), ErrInput)
		})
	}

	// Duplicate attachment IDs are rejected.
	dup := Input{
		Instructions: "Test",
		Parts:        []string{"Hello"},
		Attachments:  []Attachment{valid, valid},
		Model:        "claude-sonnet-4-6",
		MaxTokens:    128,
		MaxTurns:     1,
	}
	require.ErrorIs(t, dup.Validate(), ErrInput)
}

func TestAttachmentBudgetsEnforced(t *testing.T) {
	// Single attachment exceeding MaxAttachmentBytes is rejected before cloning/hashing.
	oversized := make([]byte, MaxAttachmentBytes+1)
	_, err := NewAttachment("too-big", AttachmentDocument, "text/plain", "big.txt", oversized)
	require.ErrorIs(t, err, ErrAttachmentSize)
	require.NotErrorIs(t, err, ErrSize)

	refTooBig := Attachment{
		ID:        "too-big-ref",
		Kind:      AttachmentDocument,
		MediaType: "text/plain",
		SHA256:    strings.Repeat("a", 64),
		Size:      MaxAttachmentBytes + 1,
	}
	err = refTooBig.ValidateReference()
	require.ErrorIs(t, err, ErrAttachmentSize)
	require.NotErrorIs(t, err, ErrSize)

	// Attachment count exceeding MaxAttachments is rejected for both host and reference validation.
	tiny := []byte("ok")
	tooMany := make([]Attachment, MaxAttachments+1)
	for i := range tooMany {
		att, attErr := NewAttachment(fmt.Sprintf("doc-%d", i), AttachmentDocument, "text/plain", "", tiny)
		require.NoError(t, attErr)
		tooMany[i] = att
	}
	inTooMany := Input{
		Instructions: "Test",
		Parts:        []string{"Hello"},
		Attachments:  tooMany,
		Model:        "claude-sonnet-4-6",
		MaxTokens:    128,
		MaxTurns:     1,
	}
	err = inTooMany.Validate()
	require.ErrorIs(t, err, ErrAttachmentCount)
	require.NotErrorIs(t, err, ErrSize)
	err = inTooMany.ValidateReference()
	require.ErrorIs(t, err, ErrAttachmentCount)
	require.NotErrorIs(t, err, ErrSize)

	// Cumulative bytes exceeding MaxTotalAttachmentBytes are rejected before newLoop clones.
	chunkSize := MaxAttachmentBytes - 1024
	chunk := bytes.Repeat([]byte("a"), chunkSize)
	att1, err := NewAttachment("doc-1", AttachmentDocument, "text/plain", "a.txt", chunk)
	require.NoError(t, err)
	att2, err := NewAttachment("doc-2", AttachmentDocument, "text/plain", "b.txt", chunk)
	require.NoError(t, err)
	att3, err := NewAttachment("doc-3", AttachmentDocument, "text/plain", "c.txt", chunk)
	require.NoError(t, err)

	inTooLargeTotal := Input{
		Instructions: "Test",
		Parts:        []string{"Hello"},
		Attachments:  []Attachment{att1, att2, att3},
		Model:        "claude-sonnet-4-6",
		MaxTokens:    128,
		MaxTurns:     1,
	}
	err = inTooLargeTotal.Validate()
	require.ErrorIs(t, err, ErrAttachmentTotalSize)
	require.NotErrorIs(t, err, ErrSize)
	err = inTooLargeTotal.ValidateReference()
	require.ErrorIs(t, err, ErrAttachmentTotalSize)
	require.NotErrorIs(t, err, ErrSize)
	_, err = newLoop(inTooLargeTotal, finalModel, noTool, syntheticCodec{})
	require.ErrorIs(t, err, ErrAttachmentTotalSize)
	require.NotErrorIs(t, err, ErrSize)

	// Exactly at MaxTotalAttachmentBytes (2 x MaxAttachmentBytes) is permitted.
	half := bytes.Repeat([]byte("b"), MaxAttachmentBytes)
	exact1, err := NewAttachment("doc-1", AttachmentDocument, "text/plain", "1.txt", half)
	require.NoError(t, err)
	exact2, err := NewAttachment("doc-2", AttachmentDocument, "text/plain", "2.txt", half)
	require.NoError(t, err)
	inExact := Input{
		Instructions: "Test",
		Parts:        []string{"Hello"},
		Attachments:  []Attachment{exact1, exact2},
		Model:        "claude-sonnet-4-6",
		MaxTokens:    128,
		MaxTurns:     1,
	}
	require.NoError(t, inExact.Validate())
}

type forbiddenStarter struct{ called bool }

func (s *forbiddenStarter) Start(context.Context, Isolation) (Instance, error) {
	s.called = true
	return nil, ErrSandbox
}

func TestHostRejectsReferenceOnlyAttachmentBeforeLaunch(t *testing.T) {
	refOnly := Attachment{
		ID:        "ref-only-1",
		Kind:      AttachmentImage,
		MediaType: "image/png",
		Filename:  "photo.png",
		SHA256:    strings.Repeat("b", 64),
		Size:      128,
		// Data intentionally omitted: host inputs must supply verified bytes.
	}
	require.NoError(t, refOnly.ValidateReference())
	require.ErrorIs(t, refOnly.Validate(), ErrInput)

	in := Input{
		Instructions: "Describe image.",
		Parts:        []string{"Inspect."},
		Attachments:  []Attachment{refOnly},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     1,
	}
	require.NoError(t, in.ValidateReference())
	require.ErrorIs(t, in.Validate(), ErrInput)

	_, err := newLoop(in, finalModel, noTool, syntheticCodec{})
	require.ErrorIs(t, err, ErrInput)

	starter := &forbiddenStarter{}
	digest := "sha256:" + strings.Repeat("a", 64)
	h := Host{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runscForTest,
			Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
			Starter: starter,
			Codec:   syntheticCodec{},
		},
		Authority: &grant{},
		Model:     finalModel,
		Tool:      noTool,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err = h.Run(ctx, in)
	require.ErrorIs(t, err, ErrInput)
	require.False(t, starter.called, "Host.Run must refuse reference-only attachments before launching the sandbox")
}

func TestAttachmentCodecVerificationBothProfiles(t *testing.T) {
	imgData, _ := testpng.Generate(t, 8, 8, false)
	imgAtt, err := NewAttachment("photo-1", AttachmentImage, "image/png", "photo.png", imgData)
	require.NoError(t, err)
	namelessImgAtt, err := NewAttachment("photo-2", AttachmentImage, "image/png", "", imgData)
	require.NoError(t, err)

	pdfData := []byte("%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n")
	docAtt, err := NewAttachment("doc-1", AttachmentDocument, "application/pdf", "spec.pdf", pdfData)
	require.NoError(t, err)
	namelessDocAtt, err := NewAttachment("doc-2", AttachmentDocument, "application/pdf", "", pdfData)
	require.NoError(t, err)

	// Claude block verifier: accepts canonical hash references for all attachments;
	// accepts inline base64 only when declared metadata can be attested (filename empty);
	// rejects inline blocks when filename is declared, remote URLs and tampered hashes.
	t.Run("claude_blocks", func(t *testing.T) {
		hashRef := fields{"type": raw(`"text"`), "text": mustRaw(t, imgAtt.Reference())}
		require.True(t, verifyClaudeAttachmentBlock(hashRef, imgAtt, DefaultMaxFrame))
		docHashRef := fields{"type": raw(`"text"`), "text": mustRaw(t, docAtt.Reference())}
		require.True(t, verifyClaudeAttachmentBlock(docHashRef, docAtt, DefaultMaxFrame))

		tamperedRef := fields{"type": raw(`"text"`), "text": mustRaw(t, strings.Replace(imgAtt.Reference(), imgAtt.SHA256, strings.Repeat("f", 64), 1))}
		require.False(t, verifyClaudeAttachmentBlock(tamperedRef, imgAtt, DefaultMaxFrame))

		inlineImg := fields{
			"type": raw(`"image"`),
			"source": mustRaw(t, map[string]any{
				"type":       "base64",
				"media_type": "image/png",
				"data":       base64.StdEncoding.EncodeToString(imgData),
			}),
		}
		// Claude inline image/document blocks carry no filename field, so attachments
		// declaring a filename must use the canonical hash reference.
		require.False(t, verifyClaudeAttachmentBlock(inlineImg, imgAtt, DefaultMaxFrame))
		require.True(t, verifyClaudeAttachmentBlock(inlineImg, namelessImgAtt, DefaultMaxFrame))

		inlineDoc := fields{
			"type": raw(`"document"`),
			"source": mustRaw(t, map[string]any{
				"type":       "base64",
				"media_type": "application/pdf",
				"data":       base64.StdEncoding.EncodeToString(pdfData),
			}),
		}
		require.False(t, verifyClaudeAttachmentBlock(inlineDoc, docAtt, DefaultMaxFrame))
		require.True(t, verifyClaudeAttachmentBlock(inlineDoc, namelessDocAtt, DefaultMaxFrame))

		// Remote URLs are never allowed (incompatible with network-off).
		remoteURL := fields{
			"type": raw(`"image"`),
			"source": mustRaw(t, map[string]any{
				"type": "url",
				"url":  "https://example.invalid/photo.png",
			}),
		}
		require.False(t, verifyClaudeAttachmentBlock(remoteURL, namelessImgAtt, DefaultMaxFrame))

		// Tampered inline bytes fail hash check.
		tamperedInline := fields{
			"type": raw(`"image"`),
			"source": mustRaw(t, map[string]any{
				"type":       "base64",
				"media_type": "image/png",
				"data":       base64.StdEncoding.EncodeToString(append(bytes.Clone(imgData), 0)),
			}),
		}
		require.False(t, verifyClaudeAttachmentBlock(tamperedInline, namelessImgAtt, DefaultMaxFrame))
	})

	// Codex block verifier & prompt formatting: accepts canonical hash references
	// for all attachments; accepts inline input_image only when filename is empty
	// and inline input_file only when filename matches and file_data carries a
	// matching data:<media_type>;base64, prefix.
	t.Run("codex_blocks", func(t *testing.T) {
		in := Input{
			Instructions: "Inspect attachments.",
			Parts:        []string{"Inspect these."},
			Attachments:  []Attachment{imgAtt, docAtt},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    1024,
			MaxTurns:     1,
		}
		prompt := FormatCodexPrompt(in)
		require.Contains(t, prompt, imgAtt.SHA256)
		require.Contains(t, prompt, docAtt.SHA256)

		dataURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(imgData)
		inlineImg := fields{"type": raw(`"input_image"`), "image_url": mustRaw(t, dataURL)}
		// Codex input_image cannot attest filename, so named images require canonical references.
		require.False(t, verifyCodexAttachmentBlock(inlineImg, imgAtt, DefaultMaxFrame))
		require.True(t, verifyCodexAttachmentBlock(fields{"type": raw(`"input_text"`), "text": mustRaw(t, imgAtt.Reference())}, imgAtt, DefaultMaxFrame))
		require.True(t, verifyCodexAttachmentBlock(inlineImg, namelessImgAtt, DefaultMaxFrame))

		// Unsupported detail field must be rejected (not in host Attachment contract).
		for _, detailVal := range []raw{raw(`"high"`), raw(`"auto"`), raw(`"smuggled"`), raw(`null`)} {
			withDetail := fields{
				"type":      raw(`"input_image"`),
				"image_url": mustRaw(t, dataURL),
				"detail":    detailVal,
			}
			require.False(t, verifyCodexAttachmentBlock(withDetail, namelessImgAtt, DefaultMaxFrame))
		}

		// Base64 containing newlines must be rejected.
		newlineB64 := base64.StdEncoding.EncodeToString(imgData)
		newlineB64 = newlineB64[:4] + "\n" + newlineB64[4:]
		require.False(t, verifyCodexAttachmentBlock(fields{
			"type":      raw(`"input_image"`),
			"image_url": mustRaw(t, "data:image/png;base64,"+newlineB64),
		}, namelessImgAtt, DefaultMaxFrame))

		remoteImg := fields{"type": raw(`"input_image"`), "image_url": raw(`"https://example.invalid/a.png"`)}
		require.False(t, verifyCodexAttachmentBlock(remoteImg, namelessImgAtt, DefaultMaxFrame))

		docDataURL := "data:application/pdf;base64," + base64.StdEncoding.EncodeToString(pdfData)
		inlineDoc := fields{
			"type":      raw(`"input_file"`),
			"filename":  raw(`"spec.pdf"`),
			"file_data": mustRaw(t, docDataURL),
		}
		require.True(t, verifyCodexAttachmentBlock(inlineDoc, docAtt, DefaultMaxFrame))

		// Bare base64 without data:<media_type>;base64, prefix cannot attest media_type and must be rejected.
		require.False(t, verifyCodexAttachmentBlock(fields{
			"type":      raw(`"input_file"`),
			"filename":  raw(`"spec.pdf"`),
			"file_data": mustRaw(t, base64.StdEncoding.EncodeToString(pdfData)),
		}, docAtt, DefaultMaxFrame))
		require.False(t, verifyCodexAttachmentBlock(fields{
			"type":      raw(`"input_file"`),
			"filename":  raw(`"spec.pdf"`),
			"file_data": mustRaw(t, "data:text/plain;base64,"+base64.StdEncoding.EncodeToString(pdfData)),
		}, docAtt, DefaultMaxFrame))

		// Filename must match the host Attachment contract exactly.
		require.False(t, verifyCodexAttachmentBlock(fields{
			"type":      raw(`"input_file"`),
			"filename":  raw(`"other.pdf"`),
			"file_data": mustRaw(t, docDataURL),
		}, docAtt, DefaultMaxFrame))
		require.False(t, verifyCodexAttachmentBlock(fields{
			"type":      raw(`"input_file"`),
			"file_data": mustRaw(t, docDataURL),
		}, docAtt, DefaultMaxFrame))
		require.False(t, verifyCodexAttachmentBlock(fields{
			"type":      raw(`"input_file"`),
			"filename":  raw(`null`),
			"file_data": mustRaw(t, docDataURL),
		}, docAtt, DefaultMaxFrame))

		require.True(t, verifyCodexAttachmentBlock(fields{
			"type":      raw(`"input_file"`),
			"file_data": mustRaw(t, docDataURL),
		}, namelessDocAtt, DefaultMaxFrame))
		for _, badName := range []raw{raw(`"injected.pdf"`), raw(`""`), raw(`null`)} {
			require.False(t, verifyCodexAttachmentBlock(fields{
				"type":      raw(`"input_file"`),
				"filename":  badName,
				"file_data": mustRaw(t, docDataURL),
			}, namelessDocAtt, DefaultMaxFrame))
		}

		remoteDoc := fields{
			"type":     raw(`"input_file"`),
			"file_url": raw(`"https://example.invalid/spec.pdf"`),
		}
		require.False(t, verifyCodexAttachmentBlock(remoteDoc, docAtt, DefaultMaxFrame))

		// No-attachment input leaves Codex prompt completely unchanged.
		plain := Input{Parts: []string{"Hello world"}}
		require.Equal(t, "Hello world", FormatCodexPrompt(plain))

		// verifyCodexUserContent accepts hash-reference single block and inline multi-block
		// when metadata is representable inline, and rejects named inline images or tampered hashes.
		single := []fields{{"type": raw(`"input_text"`), "text": mustRaw(t, prompt+"\n")}}
		require.True(t, verifyCodexUserContent(single, in, DefaultMaxFrame))
		badSingle := []fields{{"type": raw(`"input_text"`), "text": mustRaw(t, strings.Replace(prompt, imgAtt.SHA256, strings.Repeat("0", 64), 1)+"\n")}}
		require.False(t, verifyCodexUserContent(badSingle, in, DefaultMaxFrame))

		// Named image in multi-block form must be rejected inline and accepted via canonical reference.
		namedMultiInline := []fields{
			{"type": raw(`"input_text"`), "text": raw(`"Inspect these."`)},
			inlineImg,
			inlineDoc,
		}
		require.False(t, verifyCodexUserContent(namedMultiInline, in, DefaultMaxFrame))
		namedMultiCanonical := []fields{
			{"type": raw(`"input_text"`), "text": raw(`"Inspect these."`)},
			{"type": raw(`"input_text"`), "text": mustRaw(t, imgAtt.Reference())},
			inlineDoc,
		}
		require.True(t, verifyCodexUserContent(namedMultiCanonical, in, DefaultMaxFrame))

		inlineIn := Input{
			Instructions: "Inspect attachments.",
			Parts:        []string{"Inspect these."},
			Attachments:  []Attachment{namelessImgAtt, docAtt},
			Model:        "claude-sonnet-4-6",
			MaxTokens:    1024,
			MaxTurns:     1,
		}
		multi := []fields{
			{"type": raw(`"input_text"`), "text": raw(`"Inspect these."`)},
			inlineImg,
			inlineDoc,
		}
		require.True(t, verifyCodexUserContent(multi, inlineIn, DefaultMaxFrame))
		require.False(t, verifyCodexUserContent(multi[:2], inlineIn, DefaultMaxFrame))

		// Empty expected prompt text with separate attachment blocks must require
		// an exact JSON string ("" or "\n") and reject absent, null or non-string
		// values (G2).
		emptyIn := Input{
			Parts:       []string{""},
			Attachments: []Attachment{namelessImgAtt},
		}
		require.True(t, verifyCodexUserContent([]fields{
			{"type": raw(`"input_text"`), "text": raw(`""`)},
			inlineImg,
		}, emptyIn, DefaultMaxFrame))
		require.True(t, verifyCodexUserContent([]fields{
			{"type": raw(`"input_text"`), "text": raw(`"\n"`)},
			inlineImg,
		}, emptyIn, DefaultMaxFrame))
		for _, badBlock := range []fields{
			{"type": raw(`"input_text"`)},
			{"type": raw(`"input_text"`), "text": raw(`null`)},
			{"type": raw(`"input_text"`), "text": raw(`0`)},
			{"type": raw(`"input_text"`), "text": raw(`false`)},
			{"type": raw(`"input_text"`), "text": raw(`{}`)},
			{"type": raw(`"input_text"`), "text": raw(`[]`)},
		} {
			require.False(t, verifyCodexUserContent([]fields{badBlock, inlineImg}, emptyIn, DefaultMaxFrame), "accepted malformed text block: %v", badBlock)
		}
	})
}

func TestAttachmentHostRoundTrip(t *testing.T) {
	largePNG, _ := testpng.Generate(t, 320, 320, true)
	require.Greater(t, len(largePNG), MaxFrame)
	att, err := NewAttachment("scan-1", AttachmentImage, "image/png", "scan.png", largePNG)
	require.NoError(t, err)

	in := Input{
		Instructions: "Describe attachment.",
		Parts:        []string{"Look at this image."},
		Attachments:  []Attachment{att},
		Model:        "host-selected",
		MaxTokens:    64,
		MaxTurns:     2,
		Tools:        []Definition{{Name: "lookup", Description: "Look up.", Schema: json.RawMessage(`{"type":"object"}`)}},
	}

	var received Conversation
	s := syntheticStarter{peer: make(chan net.Conn, 1)}
	digest := "sha256:" + strings.Repeat("a", 64)
	codec := attachmentCheckingCodec{}
	h := Host{
		Profile: Profile{
			ID:      "fixture",
			Policy:  digest,
			Runtime: runscForTest,
			Config:  Config{Image: digest, Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
			Starter: s,
			Codec:   codec,
		},
		Authority: &grant{},
		Model: func(_ context.Context, c Conversation) (Answer, CallbackError) {
			received = c.clone()
			return Answer{Text: "saw-image"}, CallbackError{}
		},
		Tool: noTool,
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan completion, 1)
	go func() {
		r, e := h.Run(ctx, in)
		done <- completion{r, e}
	}()
	conn := <-s.peer
	defer conn.Close()
	dec := json.NewDecoder(conn)
	var start Start
	require.NoError(t, dec.Decode(&start))
	require.Len(t, start.Input.Attachments, 1)
	require.Nil(t, start.Input.Attachments[0].Data)
	require.Equal(t, att.SHA256, start.Input.Attachments[0].SHA256)

	// Send infer carrying the attachment's canonical hash reference.
	body, err := json.Marshal(map[string]any{"ref": start.Input.Attachments[0].Reference()})
	require.NoError(t, err)
	infer, err := json.Marshal(Event{Kind: "infer", ID: 1, Route: "inference", Query: "none", Body: body})
	require.NoError(t, err)
	require.Less(t, len(infer), MaxFrame)
	send(t, conn, string(infer))
	var reply Response
	require.NoError(t, dec.Decode(&reply))
	require.True(t, reply.Final)
	send(t, conn, exitFrame)

	got := <-done
	require.NoError(t, got.err)
	require.Equal(t, "saw-image", got.result.Text)
	require.Len(t, received.Input.Attachments, 1)
	require.Equal(t, largePNG, received.Input.Attachments[0].Data)
	decoded, err := png.Decode(bytes.NewReader(received.Input.Attachments[0].Data))
	require.NoError(t, err)
	require.Equal(t, image.Rect(0, 0, 320, 320), decoded.Bounds())
}

func TestAttachmentWireCodecLargePNGRoundTripBothProfiles(t *testing.T) {
	largePNG, _ := testpng.Generate(t, 320, 320, true)
	require.Greater(t, len(largePNG), MaxFrame)
	att, err := NewAttachment("img-1", AttachmentImage, "image/png", "sample.png", largePNG)
	require.NoError(t, err)

	in := Input{
		Instructions: "Describe the attached image.",
		Parts:        []string{"Inspect the attachment."},
		Attachments:  []Attachment{att},
		Model:        "claude-sonnet-4-6",
		MaxTokens:    8192,
		MaxTurns:     1,
	}

	for _, profileID := range []string{"claude", "codex"} {
		t.Run(profileID, func(t *testing.T) {
			pol, policyDigest, err := LoadPolicy(profileID)
			require.NoError(t, err)

			envReminder := "Environment\nOS Version: Linux 6.12.0-test"
			skillsText := "skills-test-block"
			permText := "permissions-test-block"
			codexEnvText := "environment date 2026-12-20"
			codec := &wireCodec{
				policy: pol,
				label:  in.Model,
				fp: wireFingerprints{
					claudeEnv:   fingerprint(kernel.ReplaceAllString(envReminder, "OS Version: Linux KERNEL")),
					codexPerm:   fingerprint(permText),
					codexSkills: fingerprint(skillsText),
					codexEnv:    fingerprint(dateValue.ReplaceAllString(codexEnvText, "DATE")),
				},
			}

			var received Conversation
			s := syntheticStarter{peer: make(chan net.Conn, 1)}
			h := Host{
				Profile: Profile{
					ID:      profileID,
					Policy:  policyDigest,
					Runtime: runscForTest,
					Config:  Config{Image: "sha256:" + strings.Repeat("a", 64), Heartbeat: 500 * time.Millisecond, Lease: 2 * time.Second, Grace: time.Second},
					Starter: s,
					Codec:   codec,
				},
				Authority: &grant{},
				Model: func(_ context.Context, c Conversation) (Answer, CallbackError) {
					received = c.clone()
					return Answer{Text: "image-inspected"}, CallbackError{}
				},
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan completion, 1)
			go func() { r, e := h.Run(ctx, in); done <- completion{r, e} }()

			conn := <-s.peer
			defer conn.Close()
			dec := json.NewDecoder(conn)
			var start Start
			require.NoError(t, dec.Decode(&start))
			require.Len(t, start.Input.Attachments, 1)
			require.Nil(t, start.Input.Attachments[0].Data)
			require.NoError(t, start.Input.ValidateReference())

			var inferBody []byte
			query := "none"
			if profileID == "claude" {
				query = "beta"
				inferBody, err = json.Marshal(map[string]any{
					"model":      in.Model,
					"stream":     true,
					"thinking":   map[string]any{"type": "disabled"},
					"max_tokens": 1024,
					"tools":      []any{},
					"system": []any{
						map[string]any{"type": "text", "text": "x-anthropic-billing-header: cc_version=" + pinnedClaudeCLIVersion + ".abc123; cc_entrypoint=sdk-cli;"},
						map[string]any{"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."},
						map[string]any{"type": "text", "text": in.Instructions},
					},
					"messages": []any{
						map[string]any{
							"role": "user",
							"content": []any{
								map[string]any{"type": "text", "text": envReminder},
								map[string]any{"type": "text", "text": "<system-reminder>\nYou are powered by the model named Sonnet 4.6. The exact model ID is claude-sonnet-4-6. Assistant knowledge cutoff is August 2025.\n</system-reminder>"},
								map[string]any{"type": "text", "text": "<system-reminder>\n<total_tokens>100000 tokens left</total_tokens>\n</system-reminder>"},
								map[string]any{"type": "text", "text": "<system-reminder>\nToday's date is 2026-12-20.\n</system-reminder>\n"},
								map[string]any{"type": "text", "text": start.Input.Parts[0]},
								map[string]any{"type": "text", "text": start.Input.Attachments[0].Reference()},
							},
						},
					},
				})
			} else {
				inferBody, err = json.Marshal(map[string]any{
					"model":        "gpt-4.1",
					"stream":       true,
					"store":        false,
					"instructions": in.Instructions,
					"tools":        []any{},
					"input": []any{
						map[string]any{
							"type": "message",
							"role": "developer",
							"content": []any{
								map[string]any{"type": "input_text", "text": skillsText},
								map[string]any{"type": "input_text", "text": permText},
							},
						},
						map[string]any{
							"type": "message",
							"role": "user",
							"content": []any{
								map[string]any{"type": "input_text", "text": codexEnvText},
							},
						},
						map[string]any{
							"type": "message",
							"role": "user",
							"content": []any{
								map[string]any{"type": "input_text", "text": FormatCodexPrompt(start.Input) + "\n"},
							},
						},
					},
				})
			}
			require.NoError(t, err)
			inferFrameBytes, err := json.Marshal(Event{Kind: "infer", ID: 1, Route: pol.Path, Query: query, Body: inferBody})
			require.NoError(t, err)
			require.Less(t, len(inferFrameBytes), MaxFrame)
			send(t, conn, string(inferFrameBytes))

			var reply Response
			require.NoError(t, dec.Decode(&reply))
			require.Equal(t, "reply", reply.Kind)
			require.True(t, reply.Final)
			send(t, conn, exitFrame)

			got := <-done
			require.NoError(t, got.err)
			require.Equal(t, "image-inspected", got.result.Text)
			require.Len(t, received.Input.Attachments, 1)
			require.Equal(t, att.SHA256, received.Input.Attachments[0].SHA256)
			require.Equal(t, largePNG, received.Input.Attachments[0].Data)
			decoded, err := png.Decode(bytes.NewReader(received.Input.Attachments[0].Data))
			require.NoError(t, err, "round-tripped PNG must decode cleanly after %s profile round-trip", profileID)
			require.Equal(t, image.Rect(0, 0, 320, 320), decoded.Bounds())
		})
	}
}

type attachmentCheckingCodec struct{}

func (attachmentCheckingCodec) ToolName(name string) string { return name }
func (attachmentCheckingCodec) Encode(a Answer) (json.RawMessage, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	return json.Marshal(string(b))
}
func (attachmentCheckingCodec) Verify(route, query string, body json.RawMessage, want Conversation) error {
	if route != "inference" || query != "none" || len(want.Input.Attachments) != 1 {
		return ErrAuxiliary
	}
	var m map[string]string
	if StrictDecode(body, &m) != nil || m["ref"] != want.Input.Attachments[0].Reference() {
		return &RequestFault{"attachment"}
	}
	return nil
}

func TestCodexWireCodecEmptyPromptTextTypeChecks(t *testing.T) {
	pngBytes, _ := testpng.Generate(t, 4, 4, false)
	att, err := NewAttachment("img-1", AttachmentImage, "image/png", "dot.png", pngBytes)
	require.NoError(t, err)

	pol, _, err := LoadPolicy("codex")
	require.NoError(t, err)

	skillsText := "skills-test-block"
	permText := "permissions-test-block"
	codexEnvText := "environment date 2026-12-20"
	codec := &wireCodec{
		policy: pol,
		label:  "gpt-4.1",
		fp: wireFingerprints{
			codexPerm:   fingerprint(permText),
			codexSkills: fingerprint(skillsText),
			codexEnv:    fingerprint(dateValue.ReplaceAllString(codexEnvText, "DATE")),
		},
	}

	conv := Conversation{
		Input: Input{
			Instructions: "Inspect image.",
			Parts:        []string{""},
			Attachments:  []Attachment{att},
			Model:        "gpt-4.1",
			MaxTokens:    1024,
			MaxTurns:     1,
		},
	}

	buildBody := func(promptBlock map[string]any) []byte {
		b, mErr := json.Marshal(map[string]any{
			"model":        "gpt-4.1",
			"stream":       true,
			"store":        false,
			"instructions": conv.Input.Instructions,
			"tools":        []any{},
			"input": []any{
				map[string]any{
					"type": "message",
					"role": "developer",
					"content": []any{
						map[string]any{"type": "input_text", "text": skillsText},
						map[string]any{"type": "input_text", "text": permText},
					},
				},
				map[string]any{
					"type": "message",
					"role": "user",
					"content": []any{
						map[string]any{"type": "input_text", "text": codexEnvText},
					},
				},
				map[string]any{
					"type": "message",
					"role": "user",
					"content": []any{
						promptBlock,
						map[string]any{"type": "input_text", "text": att.Reference()},
					},
				},
			},
		})
		require.NoError(t, mErr)
		return b
	}

	require.NoError(t, codec.Verify(pol.Path, "none", buildBody(map[string]any{"type": "input_text", "text": ""}), conv))
	require.NoError(t, codec.Verify(pol.Path, "none", buildBody(map[string]any{"type": "input_text", "text": "\n"}), conv))

	for name, bad := range map[string]map[string]any{
		"missing": {"type": "input_text"},
		"null":    {"type": "input_text", "text": nil},
		"number":  {"type": "input_text", "text": 42},
		"bool":    {"type": "input_text", "text": true},
		"object":  {"type": "input_text", "text": map[string]any{}},
		"array":   {"type": "input_text", "text": []any{}},
	} {
		t.Run(name, func(t *testing.T) {
			err := codec.Verify(pol.Path, "none", buildBody(bad), conv)
			require.ErrorIs(t, err, ErrRequest)
		})
	}

	// Sibling check: textBlock must also reject null or non-string text values.
	for _, bad := range []fields{
		{"type": raw(`"text"`)},
		{"type": raw(`"text"`), "text": raw(`null`)},
		{"type": raw(`"text"`), "text": raw(`123`)},
		{"type": raw(`"text"`), "text": raw(`{}`)},
	} {
		require.False(t, textBlockWithLimit(bad, DefaultMaxFrame))
	}
	require.True(t, textBlockWithLimit(fields{"type": raw(`"text"`), "text": raw(`""`)}, DefaultMaxFrame))
}

func mustRaw(t *testing.T, v any) raw {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func TestNewAttachmentValidatesMetadataBeforeCopyAndHashesOnceOverOwnedCopy(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 2<<20)

	invalidCases := []struct {
		name      string
		id        string
		kind      AttachmentKind
		mediaType string
		filename  string
	}{
		{name: "bad_id", id: "../escape", kind: AttachmentImage, mediaType: "image/png", filename: "a.png"},
		{name: "bad_kind", id: "img-1", kind: "video", mediaType: "image/png", filename: "a.png"},
		{name: "bad_media_type", id: "img-1", kind: AttachmentImage, mediaType: "application/pdf", filename: "a.png"},
		{name: "bad_filename", id: "img-1", kind: AttachmentImage, mediaType: "image/png", filename: "dir/a.png"},
	}

	origSum := attachmentSum256
	t.Cleanup(func() { attachmentSum256 = origSum })

	for _, tc := range invalidCases {
		t.Run("rejects_before_copy_and_hash_"+tc.name, func(t *testing.T) {
			var hashes int
			attachmentSum256 = func(b []byte) [sha256.Size]byte {
				hashes++
				return origSum(b)
			}
			t.Cleanup(func() { attachmentSum256 = origSum })

			allocs := testing.AllocsPerRun(10, func() {
				_, err := NewAttachment(tc.id, tc.kind, tc.mediaType, tc.filename, big)
				if err != ErrInput {
					t.Fatalf("expected ErrInput, got %v", err)
				}
			})
			require.Equal(t, 0, hashes, "invalid metadata must not hash payload")
			require.Equal(t, float64(0), allocs,
				"invalid metadata must be rejected before cloning %d-byte payload", len(big))
		})
	}

	t.Run("valid_hashes_once_over_owned_copy", func(t *testing.T) {
		var hashedPtrs []*byte
		attachmentSum256 = func(b []byte) [sha256.Size]byte {
			if len(b) > 0 {
				hashedPtrs = append(hashedPtrs, &b[0])
			}
			return origSum(b)
		}
		t.Cleanup(func() { attachmentSum256 = origSum })

		src := []byte("owned-attachment-payload")
		att, err := NewAttachment("doc-1", AttachmentDocument, "text/plain", "note.txt", src)
		require.NoError(t, err)
		require.Len(t, hashedPtrs, 1, "NewAttachment must hash bytes exactly once")
		require.NotSame(t, &src[0], hashedPtrs[0], "NewAttachment must hash the owned copy, not caller slice")
		require.Same(t, &att.Data[0], hashedPtrs[0], "NewAttachment must hash the owned copy stored on Attachment.Data")
		require.Equal(t, fmt.Sprintf("%x", origSum(src)), att.SHA256)
		require.Equal(t, int64(len(src)), att.Size)

		// Mutating caller slice after construction must not affect owned bytes or validation.
		src[0] = 'X'
		require.Equal(t, []byte("owned-attachment-payload"), att.Data)
		attachmentSum256 = origSum
		require.NoError(t, att.Validate())
	})
}

// An attachment's inline source is checked under the attempt's frame limit,
// like the request that carries it: an image whose base64 form is above the
// default frame limit verifies under a configured larger one.
func TestClaudeInlineAttachmentVerifiesUnderTheConfiguredFrameLimit(t *testing.T) {
	data := bytes.Repeat([]byte{0x89, 'P', 'N', 'G'}, 60<<10) // 240 KiB, about 320 KiB as base64
	att, err := NewAttachment("img_big", AttachmentImage, "image/png", "", data)
	require.NoError(t, err)
	block := fields{
		"type": raw(`"image"`),
		"source": mustRaw(t, map[string]any{
			"type":       "base64",
			"media_type": "image/png",
			"data":       base64.StdEncoding.EncodeToString(data),
		}),
	}
	require.Greater(t, len(block["source"]), DefaultMaxFrame)
	require.True(t, verifyClaudeAttachmentBlock(block, att, 1<<20))
	require.False(t, verifyClaudeAttachmentBlock(block, att, DefaultMaxFrame), "the default frame limit still bounds it")
}

// An empty prompt still carries its attachment references: the Codex prompt
// the runner writes and the codec expects must name every attachment.
func TestCodexPromptKeepsAttachmentReferencesWhenThePromptIsEmpty(t *testing.T) {
	att, err := NewAttachment("img_1", AttachmentImage, "image/png", "", []byte{0x89, 'P', 'N', 'G'})
	require.NoError(t, err)
	in := Input{Parts: []string{""}, Attachments: []Attachment{att}}
	prompt := FormatCodexPrompt(in)
	require.Contains(t, prompt, att.Reference())
	require.Equal(t, CodexAttemptPrompt(in)+"\n"+att.Reference(), prompt)
	in.Attachments = nil
	require.Equal(t, CodexAttemptPrompt(in), FormatCodexPrompt(in))
}
