package main

import (
	"net/http"

	tether "github.com/airheartdev/agent-tether"
)

// inspect applies the shared loopback inference check under the box policy.
// The token-count route is accepted only when allowTokenCount is set.
func inspect(r *http.Request, addr string, p tether.Policy, maxFrame int, allowTokenCount bool) (tether.Event, string) {
	routes := []tether.InferenceRoute{{Path: p.Path, Query: p.Query}}
	if allowTokenCount && p.Session.TokenCountPath != "" {
		routes = append(routes, tether.InferenceRoute{Path: p.Session.TokenCountPath, Query: p.Session.TokenCountQuery})
	}
	return tether.InspectInferenceRequest(r, addr, routes, p.Credential, p.Value, maxFrame)
}
