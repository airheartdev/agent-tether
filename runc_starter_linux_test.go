//go:build linux

package agenttether

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestExportPinnedImageRootfsCancellationAndDeadline(t *testing.T) {
	dir, _ := buildPlatformFakeDocker(t)
	bin := filepath.Join(dir, "docker")
	const image = "sha256:7777777777777777777777777777777777777777777777777777777777777777"
	t.Setenv("FAKE_IMAGE_PLATFORM", image+" linux/"+runtime.GOARCH)
	t.Setenv("FAKE_DOCKER_RM_OK", "1")

	customCause := errors.New("caller aborted rootfs export")

	for _, stage := range []string{"image", "create", "export"} {
		t.Run(stage, func(t *testing.T) {
			runDockerStallStartErrorModes(t, stage, customCause, func(ctx context.Context) error {
				return exportPinnedImageRootfs(ctx, bin, image, t.TempDir())
			}, nil)
		})
	}
}

func TestDelegatedRuncStartCancelledAndExpired(t *testing.T) {
	dir := t.TempDir()
	dummyRunc := filepath.Join(dir, "runc")
	dummyDocker := filepath.Join(dir, "docker")
	require.NoError(t, os.WriteFile(dummyRunc, []byte("#!/bin/sh\nexit 0\n"), 0o700))
	require.NoError(t, os.WriteFile(dummyDocker, []byte("#!/bin/sh\nexit 0\n"), 0o700))

	starter := DelegatedRunc{
		RuncPath:   dummyRunc,
		DockerPath: dummyDocker,
	}
	iso := Isolation{
		Runtime:  runcForTest,
		Image:    "sha256:7777777777777777777777777777777777777777777777777777777777777777",
		Lease:    15 * time.Second,
		Grace:    time.Second,
		Deadline: time.Now().Add(time.Minute),
	}
	customCause := errors.New("caller aborted runc start")

	t.Run("plain-cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		inst, err := starter.Start(ctx, iso)
		require.Nil(t, inst)
		requireStartErrorMode(t, "plain-cancel", err, nil)
	})

	t.Run("custom-cause-cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(customCause)
		inst, err := starter.Start(ctx, iso)
		require.Nil(t, inst)
		requireStartErrorMode(t, "custom-cause-cancel", err, customCause)
	})

	t.Run("expired-deadline", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()
		inst, err := starter.Start(ctx, iso)
		require.Nil(t, inst)
		requireStartErrorMode(t, "expired-deadline", err, nil)
	})
}
