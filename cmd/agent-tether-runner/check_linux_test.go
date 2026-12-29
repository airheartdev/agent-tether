package main

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCheckTmpMount(t *testing.T) {
	validStatfs := func(_ string, st *unix.Statfs_t) error {
		st.Type = unix.TMPFS_MAGIC
		st.Bsize = 4096
		st.Blocks = (64 << 20) / 4096
		st.Flags = unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC
		return nil
	}
	validMountInfo := []byte("120 40 0:52 / /tmp rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=65536k,mode=1777\n")

	if err := checkTmpMount(validStatfs, validMountInfo, 64<<20, false); err != nil {
		t.Fatalf("expected valid tmpfs mount to pass, got %v", err)
	}

	// Plain tmpfs mount without nosuid,nodev,noexec.
	plainEmptyDirStatfs := func(_ string, st *unix.Statfs_t) error {
		st.Type = unix.TMPFS_MAGIC
		st.Bsize = 4096
		st.Blocks = (64 << 20) / 4096
		st.Flags = 0
		return nil
	}
	plainEmptyDirMountInfo := []byte("120 40 0:52 / /tmp rw,relatime - tmpfs tmpfs rw,size=65536k\n")
	if err := checkTmpMount(plainEmptyDirStatfs, plainEmptyDirMountInfo, 64<<20, false); err == nil {
		t.Fatal("expected plain emptyDir without nosuid,nodev,noexec to fail")
	}

	// Statfs valid but mountinfo lacks noexec (overmounted).
	overmounted := []byte(
		"120 40 0:52 / /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=65536k\n" +
			"121 120 0:53 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw,size=65536k\n",
	)
	if err := checkTmpMount(validStatfs, overmounted, 64<<20, false); err == nil {
		t.Fatal("expected overmounted /tmp without noexec to fail")
	}

	// Oversized tmpfs.
	oversizedStatfs := func(_ string, st *unix.Statfs_t) error {
		st.Type = unix.TMPFS_MAGIC
		st.Bsize = 4096
		st.Blocks = (128 << 20) / 4096
		st.Flags = unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC
		return nil
	}
	if err := checkTmpMount(oversizedStatfs, validMountInfo, 64<<20, false); err == nil {
		t.Fatal("expected 128Mi tmpfs to fail")
	}
	// D2: a box whose start frame states a 128Mi /tmp passes with one, so a
	// configured Limits.TmpfsBytes the starter provisioned is not refused.
	if err := checkTmpMount(oversizedStatfs, validMountInfo, 128<<20, false); err != nil {
		t.Fatalf("expected 128Mi tmpfs to pass under a stated 128Mi size, got %v", err)
	}

	// gVisor drops nodev from statfs and mountinfo. These are the values
	// release-20261214.0 reports for a /tmp the host mounted with nodev.
	gvisorStatfs := func(_ string, st *unix.Statfs_t) error {
		st.Type = unix.TMPFS_MAGIC
		st.Bsize = 4096
		st.Blocks = (64 << 20) / 4096
		st.Flags = unix.ST_NOSUID | unix.ST_NOEXEC
		return nil
	}
	gvisorMountInfo := []byte("20 16 0:22 / /tmp rw,nosuid,noexec - tmpfs none rw,size=65536k,mode=1777\n")
	if err := checkTmpMount(gvisorStatfs, gvisorMountInfo, 64<<20, true); err != nil {
		t.Fatalf("expected gVisor /tmp without nodev to pass under gVisor, got %v", err)
	}
	if err := checkTmpMount(gvisorStatfs, gvisorMountInfo, 64<<20, false); err == nil {
		t.Fatal("expected /tmp without nodev to fail outside gVisor")
	}
	if err := checkTmpMount(gvisorStatfs, []byte("20 16 0:22 / /tmp rw,nosuid - tmpfs none rw\n"), 64<<20, true); err == nil {
		t.Fatal("expected gVisor /tmp without noexec to fail")
	}
	if err := checkTmpMount(plainEmptyDirStatfs, gvisorMountInfo, 64<<20, true); err == nil {
		t.Fatal("expected gVisor /tmp without nosuid and noexec flags to fail")
	}
}

func TestProbeNoDeviceNodes(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may hold CAP_MKNOD")
	}
	if err := probeNoDeviceNodes(t.TempDir()); err != nil {
		t.Fatalf("expected an unprivileged process to be refused a device node, got %v", err)
	}
	if err := probeNoDeviceNodes("/nonexistent"); err == nil {
		t.Fatal("expected any refusal other than EPERM to fail")
	}
}
