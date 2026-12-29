package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	tether "github.com/airheartdev/agent-tether"
)

// errProfilesDir reports a -profiles directory that could not be loaded.
var errProfilesDir = errors.New("load host-supplied profiles")

// profileRegistry returns the registry that attempts and serve resolve profiles
// from: the built-in profiles, fixtures and codecs, plus every policy in dir
// (*.json) and every fixture in dir/fixtures when that directory exists. A
// host-supplied profile cannot replace a built-in one, and it goes through the
// same pinned-image and runtime checks, because it is resolved by the same
// Registry.ProfileForArch and run by the same Host.
func profileRegistry(dir string) (*tether.Registry, error) {
	if !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("%w: -profiles must be an absolute directory: %w", errProfilesDir, tether.ErrConfig)
	}
	reg := tether.NewRegistry()
	if err := reg.RegisterDir(dir); err != nil {
		return nil, fmt.Errorf("%w: policies in %s: %w", errProfilesDir, dir, err)
	}
	fixtures := filepath.Join(dir, "fixtures")
	if info, err := os.Stat(fixtures); err == nil && info.IsDir() {
		if err := reg.RegisterFixtureDir(fixtures); err != nil {
			return nil, fmt.Errorf("%w: fixtures in %s: %w", errProfilesDir, fixtures, err)
		}
	} else if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("%w: fixtures in %s: %w: %w", errProfilesDir, fixtures, tether.ErrConfig, err)
	}
	return reg, nil
}
