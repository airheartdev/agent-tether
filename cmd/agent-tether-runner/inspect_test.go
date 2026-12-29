package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	tether "github.com/airheartdev/agent-tether"
	"github.com/stretchr/testify/require"
)

func TestInspectCredentialValidation(t *testing.T) {
	const addr = "127.0.0.1:8080"
	newReq := func(headers map[string][]string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"ok":true}`))
		req.Host = addr
		for k, vs := range headers {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		return req
	}

	t.Run("accepts_supported_headers_with_exact_placeholder", func(t *testing.T) {
		for _, tc := range []struct {
			header string
			value  string
		}{
			{"X-Api-Key", "placeholder"},
			{"Authorization", "Bearer placeholder"},
		} {
			p := tether.Policy{Path: "/v1/messages", Credential: tc.header, Value: tc.value}
			ev, fault := inspect(newReq(map[string][]string{tc.header: {tc.value}}), addr, p, tether.DefaultMaxFrame, false)
			require.Empty(t, fault)
			require.Equal(t, "infer", ev.Kind)
		}
	})

	t.Run("rejects_missing_wrong_duplicate_or_extra_credential_headers", func(t *testing.T) {
		p := tether.Policy{Path: "/v1/messages", Credential: "X-Api-Key", Value: "placeholder"}
		cases := []struct {
			name    string
			headers map[string][]string
		}{
			{"missing", nil},
			{"wrong_value", map[string][]string{"X-Api-Key": {"wrong"}}},
			{"duplicate_matching", map[string][]string{"X-Api-Key": {"placeholder", "placeholder"}}},
			{"extra_authorization", map[string][]string{"X-Api-Key": {"placeholder"}, "Authorization": {"Bearer secret"}}},
			{"extra_proxy_authorization", map[string][]string{"X-Api-Key": {"placeholder"}, "Proxy-Authorization": {"Basic secret"}}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, fault := inspect(newReq(tc.headers), addr, p, tether.DefaultMaxFrame, false)
				require.Equal(t, "credential", fault)
			})
		}
	})

	t.Run("rejects_unrecognized_or_unsupported_policy_credential_header", func(t *testing.T) {
		for _, badHeader := range []string{"", "X-Custom-Key", "Proxy-Authorization", "x-api-key", "authorization"} {
			p := tether.Policy{Path: "/v1/messages", Credential: badHeader, Value: "placeholder"}
			_, fault := inspect(newReq(nil), addr, p, tether.DefaultMaxFrame, false)
			require.Equal(t, "credential", fault, "unrecognized header %q with no headers must fail closed", badHeader)
			if badHeader != "" {
				_, fault = inspect(newReq(map[string][]string{badHeader: {"placeholder"}}), addr, p, tether.DefaultMaxFrame, false)
				require.Equal(t, "credential", fault, "unrecognized header %q even when sent must fail closed", badHeader)
			}
		}
	})

	t.Run("rejects_empty_policy_credential_value", func(t *testing.T) {
		p := tether.Policy{Path: "/v1/messages", Credential: "X-Api-Key", Value: ""}
		_, fault := inspect(newReq(map[string][]string{"X-Api-Key": {""}}), addr, p, tether.DefaultMaxFrame, false)
		require.Equal(t, "credential", fault)
	})
}
