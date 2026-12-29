package main

import (
	"context"
	"net/http"

	tether "github.com/airheartdev/agent-tether"
)

// listener is the loopback inference endpoint shared with insecure-dev
// (tether.BoxInferenceHandlerWithLimit), checking each request under the box
// policy and holding no more requests at once than limit allows.
func listener(ctx context.Context, addr string, p tether.Policy, maxFrame int, allowTokenCount bool, limit tether.BoxInferenceLimit, requests chan<- request) http.HandlerFunc {
	return tether.BoxInferenceHandlerWithLimit(ctx, func(r *http.Request) (tether.Event, string) {
		return inspect(r, addr, p, maxFrame, allowTokenCount)
	}, 0, limit, requests)
}
