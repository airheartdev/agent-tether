package agenttether

import (
	"crypto/sha256"
	"embed"
	"fmt"
)

//go:embed profiles/*.json
var policies embed.FS

type Policy struct {
	ID                    string   `json:"id"`
	Version               string   `json:"version"`
	SHA256                string   `json:"sha256"`
	Executable            string   `json:"executable"`
	Path                  string   `json:"path"`
	Query                 string   `json:"query"`
	Credential            string   `json:"credential"`
	Value                 string   `json:"value"`
	Args                  []string `json:"args"`
	Env                   []string `json:"env"`
	Disabled              []string `json:"disabled"`
	OmittedSchemaKeywords []string `json:"omitted_schema_keywords"`
	Discard               []string `json:"discard"`
	Prefix                string   `json:"prefix"`
}

func LoadPolicy(id string) (Policy, string, error) {
	if id != "claude" && id != "codex" {
		return Policy{}, "", ErrConfig
	}
	b, e := policies.ReadFile("profiles/" + id + ".json")
	if e != nil {
		return Policy{}, "", fmt.Errorf("read profile %s: %w", id, e)
	}
	var p Policy
	if e = StrictDecode(b, &p); e != nil {
		return Policy{}, "", fmt.Errorf("decode profile %s: %w", id, e)
	}
	if p.ID != id || !pinnedImage.MatchString("sha256:"+p.SHA256) {
		return Policy{}, "", ErrConfig
	}
	return p, fmt.Sprintf("sha256:%x", sha256.Sum256(b)), nil
}
