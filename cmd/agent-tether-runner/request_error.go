package main

import (
	"encoding/json"

	tether "github.com/airheartdev/agent-tether"
)

const refusal = tether.BoxRefusal

func errorJSON(category, msg string) string {
	safe := tether.SanitizePublicErrorMessage(msg, category)
	b, err := json.Marshal(map[string]any{
		"type":  "error",
		"error": map[string]string{"type": category, "message": safe},
	})
	if err != nil {
		return refusal
	}
	return string(b)
}

func formatRequestErrorBody(kind, category, msg string) string {
	safe := tether.SanitizePublicErrorMessage(msg, category)
	if kind == "infer" {
		return errorJSON(category, safe)
	}
	return safe
}
