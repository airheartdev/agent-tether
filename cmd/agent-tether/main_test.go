package main

import (
	"bytes"
	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// HOST-1. Callback configuration stays on the host and redirects cannot export conversations.
func TestCallbacks(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/other")
		w.WriteHeader(307)
	}))
	defer server.Close()
	c := callbacks{endpoint: server.URL, executable: filepath.Join(t.TempDir(), "tool")}
	require.NoError(t, c.validate(true))
	_, fault := c.model(t.Context(), tether.Conversation{})
	require.ErrorIs(t, fault.Independent, responseStatus(307))
	require.NoError(t, os.WriteFile(c.executable, []byte("#!/bin/sh\ncat >/dev/null\necho '{\"Text\":\"ok\",\"Stop\":false}'\n"), 0700))
	result, fault := c.tool(t.Context(), tether.Call{Name: "lookup"})
	require.NoError(t, fault.Independent)
	require.Equal(t, "ok", result.Text)
	c.endpoint = "http://example.org"
	require.ErrorIs(t, c.validate(true), errEndpoint)
}

// HOST-1. Streaming a tool response must enforce the frame limit.
func TestToolOutputLimit(t *testing.T) {
	var out boundedOutput
	_, err := io.Copy(&out, struct{ io.Reader }{bytes.NewReader(make([]byte, tether.MaxFrame+1))})
	require.ErrorIs(t, err, tether.ErrSize)
	require.LessOrEqual(t, out.data.Len(), tether.MaxFrame)
}
