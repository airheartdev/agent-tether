package agenttether

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ErrCgroupUnavailable reports that verified writable cgroup v2 child
// confinement (cpu, memory, pids) is not available.
var ErrCgroupUnavailable = fmt.Errorf("%w: writable cgroup v2 child confinement unavailable", ErrSandbox)

// ErrCgroupCleanup reports that a child cgroup directory could not be removed,
// after a program finished or after its setup failed. It wraps ErrSandbox.
var ErrCgroupCleanup = fmt.Errorf("%w: child cgroup could not be removed", ErrSandbox)

var requiredCgroupControllers = []string{"cpu", "memory", "pids"}

// ChildCgroup manages a per-program cgroup v2 directory underneath a root
// hierarchy, enforcing CPU, memory, swap, and PID limits and reading OOM
// events independently of the parent attempt cgroup.
type ChildCgroup struct {
	dir         string
	baselineOOM uint64
	verifyPID   func(string, int) error
	killTimeout time.Duration
}

func hasControllers(raw []byte, want []string) bool {
	fields := strings.Fields(string(raw))
	present := make(map[string]bool, len(fields))
	for _, f := range fields {
		present[f] = true
	}
	for _, w := range want {
		if !present[w] {
			return false
		}
	}
	return true
}

// VerifyCgroupRoot checks that root is a writable Linux cgroup v2 hierarchy
// exposing cpu, memory, and pids controllers.
func VerifyCgroupRoot(root string) error {
	return verifyCgroupRootWith(root, verifyCgroupFilesystem)
}

func verifyCgroupRootWith(root string, verifyFS func(string) error) error {
	if root == "" {
		return fmt.Errorf("empty cgroup root: %w", ErrCgroupUnavailable)
	}
	if err := verifyFS(root); err != nil {
		return err
	}
	controllers, err := os.ReadFile(filepath.Join(root, "cgroup.controllers"))
	if err != nil {
		return fmt.Errorf("read cgroup.controllers: %w: %w", ErrCgroupUnavailable, err)
	}
	if !hasControllers(controllers, requiredCgroupControllers) {
		return fmt.Errorf("cgroup root %s missing required controllers (cpu memory pids): %w", root, ErrCgroupUnavailable)
	}
	return nil
}

// PrepareCgroupDelegation verifies that root is a writable cgroup v2 directory
// and enables cpu, memory, and pids in cgroup.subtree_control, moving any
// internal processes out of root into root/supervisor first when needed.
func PrepareCgroupDelegation(root string) error {
	return prepareCgroupDelegationWith(root, verifyCgroupFilesystem)
}

func prepareCgroupDelegationWith(root string, verifyFS func(string) error) error {
	if err := verifyCgroupRootWith(root, verifyFS); err != nil {
		return err
	}
	subPath := filepath.Join(root, "cgroup.subtree_control")
	existing, err := os.ReadFile(subPath)
	if err != nil {
		return fmt.Errorf("read cgroup.subtree_control: %w: %w", ErrCgroupUnavailable, err)
	}
	if hasControllers(existing, requiredCgroupControllers) {
		return nil
	}
	// Respect cgroup v2 no-internal-processes rule when processes occupy root.
	// A cgroup.procs that cannot be read does not stop the attempt to enable
	// the controllers, but it is reported if that attempt then fails.
	procs, procsErr := os.ReadFile(filepath.Join(root, "cgroup.procs"))
	if procsErr != nil {
		procsErr = fmt.Errorf("read cgroup.procs: %w", procsErr)
	} else {
		pids := strings.Fields(string(procs))
		if len(pids) > 0 {
			supDir := filepath.Join(root, "supervisor")
			if err := os.Mkdir(supDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return fmt.Errorf("create supervisor cgroup: %w: %w", ErrCgroupUnavailable, err)
			}
			for _, pid := range pids {
				if err := os.WriteFile(filepath.Join(supDir, "cgroup.procs"), []byte(pid), 0600); err != nil {
					return fmt.Errorf("migrate pid %s to supervisor cgroup: %w: %w", pid, ErrCgroupUnavailable, err)
				}
			}
		}
	}
	if err := os.WriteFile(subPath, []byte("+cpu +memory +pids"), 0600); err != nil {
		return errors.Join(fmt.Errorf("enable cpu/memory/pids in cgroup.subtree_control: %w: %w", ErrCgroupUnavailable, err), procsErr)
	}
	after, err := os.ReadFile(subPath)
	if err != nil {
		return errors.Join(fmt.Errorf("read cgroup.subtree_control after write: %w: %w", ErrCgroupUnavailable, err), procsErr)
	}
	if !hasControllers(after, requiredCgroupControllers) {
		return errors.Join(fmt.Errorf("cgroup.subtree_control lacks cpu/memory/pids after write: %w", ErrCgroupUnavailable), procsErr)
	}
	return nil
}

// CreateChildCgroup creates a verified child cgroup directory under root with
// the given program resource limits. Fails closed if writable cgroup v2
// delegation or any controller is unavailable.
func CreateChildCgroup(root, name string, limits ProgramLimits) (*ChildCgroup, error) {
	return createChildCgroup(root, name, limits, verifyCgroupFilesystem)
}

func writeChildCgroupLimits(dir string, limits ProgramLimits) error {
	scratchBytes, err := validatedScratchBytes(limits.ScratchBytes)
	if err != nil {
		return err
	}
	maxCPU := MaxProgramCPUMillis()
	if limits.CPUMillis < MinProgramCPUMillis || limits.CPUMillis > maxCPU {
		return fmt.Errorf("child cpu_millis %d must be in [%d, %d]: %w", limits.CPUMillis, MinProgramCPUMillis, maxCPU, ErrConfig)
	}
	maxMem := MaxProgramMemoryBytes(limits.attemptMemory, scratchBytes)
	if limits.MemoryBytes < MinProgramMemoryBytes || limits.MemoryBytes > maxMem {
		return fmt.Errorf("child memory_bytes %d must be in [%d, %d]: %w", limits.MemoryBytes, MinProgramMemoryBytes, maxMem, ErrConfig)
	}
	maxPIDs := MaxProgramPIDs(limits.attemptMaxPIDs)
	if limits.MaxPIDs < MinProgramMaxPIDs || limits.MaxPIDs > maxPIDs {
		return fmt.Errorf("child max_pids %d must be in [%d, %d]: %w", limits.MaxPIDs, MinProgramMaxPIDs, maxPIDs, ErrConfig)
	}
	if err := os.WriteFile(filepath.Join(dir, "memory.max"), []byte(strconv.FormatInt(limits.MemoryBytes, 10)), 0600); err != nil {
		return fmt.Errorf("set child memory.max: %w: %w", ErrCgroupUnavailable, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "memory.swap.max"), []byte("0"), 0600); err != nil {
		return fmt.Errorf("set child memory.swap.max: %w: %w", ErrCgroupUnavailable, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pids.max"), []byte(strconv.Itoa(limits.MaxPIDs)), 0600); err != nil {
		return fmt.Errorf("set child pids.max: %w: %w", ErrCgroupUnavailable, err)
	}
	// cpu.max uses "<quota_us> <period_us>" with a 100ms (100000us) period.
	// Linux cgroup v2 enforces a 1000us minimum quota (10 millicores); reject
	// non-representable or non-subordinate limits rather than silently clamping.
	quotaUS := limits.CPUMillis * 100
	cpuMax := fmt.Sprintf("%d 100000", quotaUS)
	if err := os.WriteFile(filepath.Join(dir, "cpu.max"), []byte(cpuMax), 0600); err != nil {
		return fmt.Errorf("set child cpu.max: %w: %w", ErrCgroupUnavailable, err)
	}
	return nil
}

func createChildCgroup(root, name string, limits ProgramLimits, verifyFS func(string) error) (*ChildCgroup, error) {
	return createChildCgroupWith(root, name, limits, verifyFS, os.Remove)
}

// createChildCgroupWith is createChildCgroup with the removal of the child
// directory supplied, so a failing rollback can be exercised.
func createChildCgroupWith(root, name string, limits ProgramLimits, verifyFS func(string) error, remove func(string) error) (*ChildCgroup, error) {
	if root == "" || name == "" || strings.Contains(name, "/") || strings.Contains(name, "..") {
		return nil, fmt.Errorf("invalid child cgroup name: %w", ErrConfig)
	}
	if err := prepareCgroupDelegationWith(root, verifyFS); err != nil {
		return nil, err
	}

	dir := filepath.Join(root, name)
	if err := os.Mkdir(dir, 0700); err != nil {
		return nil, fmt.Errorf("create child cgroup %s: %w: %w", dir, ErrCgroupUnavailable, err)
	}
	// cleanupOnErr removes the half-built child and reports a failure to do
	// so beside the failure that caused it. A plain directory standing in for
	// a cgroup keeps its files, so it is removed with its contents.
	cleanupOnErr := func(err error) (*ChildCgroup, error) {
		rmErr := remove(dir)
		if errors.Is(rmErr, syscall.ENOTEMPTY) {
			rmErr = os.RemoveAll(dir)
		}
		if rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return nil, errors.Join(err, fmt.Errorf("remove child cgroup %s after failed setup: %w: %w", dir, ErrCgroupCleanup, rmErr))
		}
		return nil, err
	}
	if err := writeChildCgroupLimits(dir, limits); err != nil {
		return cleanupOnErr(err)
	}
	cg := &ChildCgroup{dir: dir, verifyPID: verifyPIDInCgroup}
	for _, requiredFile := range []string{"cgroup.kill", "cgroup.procs", "cgroup.events"} {
		if _, err := os.Stat(filepath.Join(dir, requiredFile)); err != nil {
			return cleanupOnErr(fmt.Errorf("child cgroup %s missing %s: %w: %w", dir, requiredFile, ErrCgroupUnavailable, err))
		}
	}
	if _, err := cg.readPopulated(); err != nil {
		return cleanupOnErr(err)
	}
	n, err := cg.readOOMKillCount()
	if err != nil {
		return cleanupOnErr(err)
	}
	cg.baselineOOM = n
	return cg, nil
}

// Dir returns the absolute path to the child cgroup directory.
func (c *ChildCgroup) Dir() string {
	if c == nil {
		return ""
	}
	return c.dir
}

// AddPID moves pid into this child cgroup and verifies attachment.
func (c *ChildCgroup) AddPID(pid int) error {
	if c == nil || c.dir == "" || pid <= 0 {
		return fmt.Errorf("cannot attach pid %d to child cgroup: %w", pid, ErrCgroupUnavailable)
	}
	if err := os.WriteFile(filepath.Join(c.dir, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0600); err != nil {
		return fmt.Errorf("attach pid %d to child cgroup %s: %w: %w", pid, c.dir, ErrCgroupUnavailable, err)
	}
	// Attachment is always verified. A cgroup with no verifier cannot say the
	// process is confined, so it says it is not.
	if c.verifyPID == nil {
		return fmt.Errorf("child cgroup %s has no attachment verifier for pid %d: %w", c.dir, pid, ErrCgroupUnavailable)
	}
	return c.verifyPID(c.dir, pid)
}

func readOOMKillFromFile(path string) (uint64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("read %s: %w: %w", path, ErrCgroupUnavailable, err)
	}
	var (
		found bool
		val   uint64
	)
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 || fields[0] != "oom_kill" {
			continue
		}
		if len(fields) != 2 {
			return 0, fmt.Errorf("malformed oom_kill line %q in %s: %w", trimmed, path, ErrCgroupUnavailable)
		}
		if found {
			return 0, fmt.Errorf("duplicate oom_kill line in %s: %w", path, ErrCgroupUnavailable)
		}
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse oom_kill value in %s: %w: %w", path, ErrCgroupUnavailable, err)
		}
		val = n
		found = true
	}
	if !found {
		return 0, fmt.Errorf("missing oom_kill counter in %s: %w", path, ErrCgroupUnavailable)
	}
	return val, nil
}

// ReadLocalOOMKillCount reads the non-hierarchical oom_kill counter from
// memory.events.local in cgroupDir so child cgroup OOMs are excluded.
func ReadLocalOOMKillCount(cgroupDir string) (uint64, bool) {
	if cgroupDir == "" {
		return 0, false
	}
	n, err := readOOMKillFromFile(filepath.Join(cgroupDir, "memory.events.local"))
	return n, err == nil
}

// ReadAttemptOOMKillCount reads non-hierarchical attempt-level oom_kill counts
// from cgroupDir/memory.events.local and, if present,
// cgroupDir/supervisor/memory.events.local. Recoverable child program OOM kills
// in sibling prog-* or programs/ cgroups are excluded.
func ReadAttemptOOMKillCount(cgroupDir string) (uint64, bool) {
	rootCount, ok := ReadLocalOOMKillCount(cgroupDir)
	if !ok {
		return 0, false
	}
	supPath := filepath.Join(cgroupDir, "supervisor", "memory.events.local")
	if _, err := os.Stat(supPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return rootCount, true
		}
		return 0, false
	}
	supCount, err := readOOMKillFromFile(supPath)
	if err != nil {
		return 0, false
	}
	return rootCount + supCount, true
}

func (c *ChildCgroup) readOOMKillCount() (uint64, error) {
	if c == nil || c.dir == "" {
		return 0, fmt.Errorf("child cgroup unavailable: %w", ErrCgroupUnavailable)
	}
	return readOOMKillFromFile(filepath.Join(c.dir, "memory.events"))
}

// OOMKilled reports whether the child cgroup recorded an oom_kill event since
// creation, returning an error if terminal OOM evidence cannot be read or parsed.
func (c *ChildCgroup) OOMKilled() (bool, error) {
	n, err := c.readOOMKillCount()
	if err != nil {
		return false, err
	}
	return n > c.baselineOOM, nil
}

func (c *ChildCgroup) readPopulated() (bool, error) {
	raw, err := os.ReadFile(filepath.Join(c.dir, "cgroup.events"))
	if err != nil {
		return false, fmt.Errorf("read cgroup.events in %s: %w: %w", c.dir, ErrCgroupUnavailable, err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if s, ok := strings.CutPrefix(strings.TrimSpace(line), "populated "); ok {
			switch strings.TrimSpace(s) {
			case "0":
				return false, nil
			case "1":
				return true, nil
			default:
				return false, fmt.Errorf("unexpected populated value %q in %s: %w", s, c.dir, ErrCgroupUnavailable)
			}
		}
	}
	return false, fmt.Errorf("cgroup.events in %s missing populated field: %w", c.dir, ErrCgroupUnavailable)
}

func (c *ChildCgroup) writeCgroupKill() error {
	f, err := os.OpenFile(filepath.Join(c.dir, "cgroup.kill"), os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open cgroup.kill in %s: %w: %w", c.dir, ErrCgroupUnavailable, err)
	}
	_, wErr := f.WriteString("1")
	cErr := f.Close()
	// A failed write and a failed close are both reported.
	if wErr != nil {
		wErr = fmt.Errorf("write cgroup.kill in %s: %w: %w", c.dir, ErrCgroupUnavailable, wErr)
	}
	if cErr != nil {
		cErr = fmt.Errorf("close cgroup.kill in %s: %w: %w", c.dir, ErrCgroupUnavailable, cErr)
	}
	return errors.Join(wErr, cErr)
}

func (c *ChildCgroup) isEmpty() (bool, error) {
	if _, err := os.Stat(c.dir); errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	procs, err := os.ReadFile(filepath.Join(c.dir, "cgroup.procs"))
	if err != nil {
		if _, statErr := os.Stat(c.dir); errors.Is(statErr, os.ErrNotExist) {
			return true, nil
		}
		return false, fmt.Errorf("read cgroup.procs in %s: %w: %w", c.dir, ErrCgroupUnavailable, err)
	}
	populated, err := c.readPopulated()
	if err != nil {
		if _, statErr := os.Stat(c.dir); errors.Is(statErr, os.ErrNotExist) {
			return true, nil
		}
		return false, err
	}
	return len(strings.Fields(string(procs))) == 0 && !populated, nil
}

// Kill terminates every process in the child cgroup via cgroup.kill and
// verifies that the entire subtree is empty (cgroup.procs empty and
// cgroup.events populated=0) before returning.
func (c *ChildCgroup) Kill() error {
	if c == nil {
		return nil
	}
	if _, err := os.Stat(c.dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := c.writeCgroupKill(); err != nil {
		return err
	}
	timeout := c.killTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		empty, err := c.isEmpty()
		if err != nil {
			return err
		}
		if empty {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("child cgroup %s still populated after cgroup.kill: %w", c.dir, ErrSandbox)
		}
		if err := c.writeCgroupKill(); err != nil {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Cleanup kills any remaining processes, verifies emptiness, and removes the
// child cgroup directory.
func (c *ChildCgroup) Cleanup() error {
	if c == nil {
		return nil
	}
	if _, err := os.Stat(c.dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := c.Kill(); err != nil {
		return err
	}
	err := os.Remove(c.dir)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	// On non-cgroupfs filesystems (e.g., unit-test temp directories), regular
	// empty fixture files remain inside the directory; fall back to RemoveAll
	// only after Kill verified emptiness and only when not on real cgroupfs.
	if errors.Is(err, syscall.ENOTEMPTY) && verifyCgroupFilesystem(c.dir) != nil {
		if rmErr := os.RemoveAll(c.dir); rmErr != nil {
			return fmt.Errorf("remove child cgroup %s: %w: %w", c.dir, ErrCgroupCleanup, rmErr)
		}
		return nil
	}
	return fmt.Errorf("remove child cgroup %s: %w: %w", c.dir, ErrCgroupCleanup, err)
}
