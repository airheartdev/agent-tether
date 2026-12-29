package main

import (
	"encoding/json"
	"strings"
	"testing"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestFormatRequestErrorBodyBoundsAndSanitizesMessages(t *testing.T) {
	t.Run("infer_valid_public_message_passes_through", func(t *testing.T) {
		body := formatRequestErrorBody("infer", "request", "rate limited, retry shortly")
		var decoded struct {
			Type  string `json:"type"`
			Error struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
		}
		require.NoError(t, json.Unmarshal([]byte(body), &decoded))
		require.Equal(t, "error", decoded.Type)
		require.Equal(t, "request", decoded.Error.Type)
		require.Equal(t, "rate limited, retry shortly", decoded.Error.Message)
	})

	t.Run("infer_oversized_or_control_message_falls_back_to_category_default", func(t *testing.T) {
		for _, bad := range []string{"", strings.Repeat("x", tether.MaxPublicErrorMessage+1), "bad\nline", "bad\x00byte"} {
			body := formatRequestErrorBody("infer", "provider", bad)
			var decoded struct {
				Error struct {
					Type    string `json:"type"`
					Message string `json:"message"`
				} `json:"error"`
			}
			require.NoError(t, json.Unmarshal([]byte(body), &decoded))
			require.Equal(t, "provider", decoded.Error.Type)
			require.Equal(t, tether.PublicFaultMessage("provider"), decoded.Error.Message)
		}
	})

	t.Run("tool_oversized_or_control_message_falls_back_to_category_default", func(t *testing.T) {
		require.Equal(t, "tool disabled by policy", formatRequestErrorBody("tool", "tool", "tool disabled by policy"))
		require.Equal(t, tether.PublicFaultMessage("tool"), formatRequestErrorBody("tool", "tool", strings.Repeat("y", tether.MaxPublicErrorMessage+10)))
		require.Equal(t, tether.PublicFaultMessage("tool"), formatRequestErrorBody("tool", "tool", "secret\r\ntrace"))
		require.Equal(t, tether.PublicFaultMessage("tool"), formatRequestErrorBody("tool", "tool", ""))
	})
}
